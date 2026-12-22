r"""Cloud5hield: near-real-time AWS flow monitoring and localhost dashboard.

Run using .\.venv\Scripts\python.exe live_monitor.py, then open
http://cloud5hield.com. Ctrl+C stops the AWS collector and dashboard.

The collector uses only the cloud5hield-reader profile, queries a rolling
20-minute window ending five minutes ago, trains an experimental baseline
once from older historical observations, and interprets snapshots locally
with Qwen3. It never executes an AI recommendation or changes AWS resources.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
import json
import queue
import subprocess
import threading
import time
import urllib.request

from sklearn.ensemble import IsolationForest

BASE = Path(__file__).resolve().parent
REPORT_PATH = BASE / "live_report.local.json"
INCIDENT_PATH = BASE / "live_incidents.local.json"
LOG_GROUP = "/cloud5hield/vpc-flow-logs"
AWS_PROFILE = "cloud5hield-reader"
MODEL_NAME = "qwen3:8b"
POLL_SECONDS = 60
WINDOW_SECONDS = 20 * 60
DELIVERY_DELAY_SECONDS = 5 * 60
AI_INTERVAL_SECONDS = 5 * 60
MAX_ITEMS = 10000
VPC = ip_network("10.0.0.0/16")


def utc(timestamp=None):
    return datetime.fromtimestamp(time.time() if timestamp is None else timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    for attempt in range(4):
        try:
            temp.replace(path)
            return
        except PermissionError:
            if attempt == 3:
                raise
            time.sleep(0.1)


def collect(start, end):
    command = ["aws", "logs", "filter-log-events", "--log-group-name", LOG_GROUP,
               "--profile", AWS_PROFILE, "--region", "us-east-2", "--start-time", str(int(start * 1000)),
               "--end-time", str(int(end * 1000)), "--max-items", str(MAX_ITEMS),
               "--output", "json", "--no-cli-pager"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=100)
    except FileNotFoundError as exc:
        raise RuntimeError("AWS CLI was not found. Check its installation and PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("AWS read timed out. The next poll will retry.") from exc
    if result.returncode:
        error = result.stderr.lower()
        if any(x in error for x in ("expired", "login", "accessdenied", "not authorized", "credential", "unauthorized")):
            raise RuntimeError("AWS authentication or permission error. Check the cloud5hield-reader profile and renew the project login if needed.")
        raise RuntimeError("AWS log retrieval failed. Check your network and CLI configuration.")
    data = json.loads(result.stdout)
    return data.get("events", []), bool(data.get("NextToken"))


def parse(events):
    records = []
    skipped = Counter()
    for event in events:
        parts = event.get("message", "").split()
        if len(parts) != 14 or parts[0] != "2":
            skipped["Unsupported format"] += 1
            continue
        if parts[13] != "OK":
            skipped[parts[13]] += 1
            continue
        if parts[12] not in ("ACCEPT", "REJECT"):
            skipped["Invalid action"] += 1
            continue
        try:
            start = int(parts[10])
        except ValueError:
            skipped["Invalid timestamp"] += 1
            continue
        records.append({"source": parts[3], "destination": parts[4], "port": parts[6],
                        "protocol": parts[7], "start": start, "action": parts[12]})
    return records, dict(skipped)


def probing(records):
    groups = defaultdict(list)
    for r in records:
        if r["protocol"] != "6" or r["action"] != "REJECT":
            continue
        try:
            source, destination = ip_address(r["source"]), ip_address(r["destination"])
            port = int(r["port"])
        except ValueError:
            continue
        if source not in VPC and destination in VPC:
            groups[(str(source), str(destination), r["start"] // 300 * 300)].append(port)
    findings = []
    for (source, destination, window), ports in groups.items():
        unique = sorted(set(ports))
        if len(unique) >= 8 and len(ports) >= 10:
            findings.append({"type": "Possible TCP port probing", "source": source, "destination": destination,
                             "window_utc": utc(window), "rejected_records": len(ports), "unique_ports": unique})
    findings.sort(key=lambda x: len(x["unique_ports"]), reverse=True)
    return findings


def make_features(records):
    windows = defaultdict(lambda: {"accepted": 0, "rejected": 0, "ports": set(), "sources": set()})
    for r in records:
        window = windows[r["start"] // 60 * 60]
        if r["action"] == "ACCEPT":
            window["accepted"] += 1
        else:
            window["rejected"] += 1
            window["sources"].add(r["source"])
            if r["protocol"] == "6":
                window["ports"].add(r["port"])
    times = sorted(windows)
    features = []
    for ts in times:
        w = windows[ts]
        features.append([w["accepted"], w["rejected"], w["rejected"] / (w["accepted"] + w["rejected"]),
                         len(w["ports"]), len(w["sources"])])
    return times, features


def train_baseline(events):
    records, _ = parse(events)
    times, features = make_features(records)
    # Edge windows can be partial because the historical query is capped.
    training = features[1:-1]
    if len(training) < 20:
        return None, len(training)
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=42)
    model.fit(training)
    return model, len(training)


def evaluate(records, model, count):
    times, features = make_features(records)
    result = {"algorithm": "Isolation Forest", "training_windows": count,
              "evaluation_windows": len(features), "status": "Fixed historical baseline"}
    if model is None:
        result["status"] = "Insufficient historical baseline data"
        return result
    if not features:
        result["status"] = "No usable windows to evaluate"
        return result
    predictions, scores = model.predict(features), model.decision_function(features)
    anomalies = [{"window_utc": utc(ts), "accepted_records": values[0], "rejected_records": values[1],
                  "rejection_rate": round(100 * values[2], 2), "anomaly_score": round(float(score), 3)}
                 for ts, values, predicted, score in zip(times, features, predictions, scores) if predicted == -1]
    anomalies.sort(key=lambda item: item["anomaly_score"])
    result.update(anomalies_detected=len(anomalies), top_anomalies=anomalies[:5])
    return result


def summarize(events, limited, model, count):
    records, skip_counts = parse(events)
    accepted = sum(r["action"] == "ACCEPT" for r in records)
    rejected = len(records) - accepted
    ports = Counter(r["port"] for r in records if r["action"] == "REJECT" and r["protocol"] == "6")
    findings = probing(records)
    summary = {"records_retrieved": len(events), "accepted": accepted, "rejected": rejected,
               "skipped": len(events) - len(records), "skip_reasons": skip_counts,
               "top_rejected_tcp_ports": ports.most_common(5), "sample_limited": limited,
               "possible_port_probing": [{k: v for k, v in x.items() if k not in ("source", "destination")} for x in findings],
               "machine_learning": evaluate(records, model, count)}
    return summary, findings


def explain(summary):
    evidence = dict(summary)
    # Keep the local prompt bounded, and never send raw source/destination IPs.
    evidence["possible_port_probing"] = summary["possible_port_probing"][:8]
    evidence["probing_match_count"] = len(summary["possible_port_probing"])
    prompt = (
        "You are a read-only security analyst for a small AWS learning lab. Architecture: "
        "VPC 10.0.0.0/16, NGINX public HTTP restricted to a trusted IP, private Python on TCP 8080 "
        "restricted to the web server security group, no inbound SSH, no deployed HTTPS or database. "
        "AWS flow records are sampled metadata, not individual connections, authentication logs or payloads. "
        "Statistical outliers are not attacks. Missing or skipped data is not proof of safety. The structured "
        "statistics are authoritative. DO NOT repeat exact numbers, port numbers or timestamps; they are already "
        "displayed. Do not infer services, attacker intent, successful compromise, rule enforcement, or misconfiguration "
        "from these records. Write three short sections: observed patterns, investigation priorities, limitations. "
        "At most 150 words. Recommend read-only checks; do not propose automatic changes. Evidence: "
        + json.dumps(evidence)
    )
    payload = json.dumps({"model": MODEL_NAME, "prompt": prompt, "stream": False, "think": False,
                          "options": {"temperature": 0, "num_predict": 300}}).encode("utf-8")
    request = urllib.request.Request("http://127.0.0.1:11434/api/generate", data=payload,
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=90) as response:
        return json.load(response).get("response", "").strip() or "Local AI returned no interpretation."


def empty_summary():
    return {"records_retrieved": 0, "accepted": 0, "rejected": 0, "skipped": 0,
            "top_rejected_tcp_ports": [], "possible_port_probing": [], "machine_learning": {}}


def worker():
    report = {"mode": "Rolling AWS monitor", "collection_status": "waiting",
              "collection_message": "Collecting a historical baseline. This may take a moment.",
              "summary": empty_summary(), "ai_report": ""}
    atomic_write(REPORT_PATH, report)
    model, count = None, 0
    baseline_attempt = 0.0
    ai_results = queue.Queue()
    ai_thread = None
    last_ai_attempt = 0.0
    while True:
        tick = time.monotonic()
        now = int(time.time()) // 60 * 60
        try:
            # Only retry baseline if it did not initialize, at most every 15 minutes.
            if model is None and tick - baseline_attempt >= 900 or baseline_attempt == 0:
                baseline_attempt = tick
                try:
                    baseline_events, baseline_limited = collect(now - 48 * 3600, now - 30 * 60)
                    model, count = train_baseline(baseline_events)
                    print(f"Historical baseline: {count} training windows; sample limited={baseline_limited}", flush=True)
                except Exception as exc:
                    print(f"Baseline unavailable: {exc}", flush=True)
            end = now - DELIVERY_DELAY_SECONDS
            start = end - WINDOW_SECONDS
            events, limited = collect(start, end)
            summary, findings = summarize(events, limited, model, count)
            atomic_write(INCIDENT_PATH, findings)
            usable = summary["accepted"] + summary["rejected"]
            report.update(mode="Rolling AWS monitor", collection_status="ok" if usable else "no_data",
                          generated_at_utc=utc(), window_start_utc=utc(start), window_end_utc=utc(end),
                          summary=summary, collection_message="")
            # AI runs on a separate thread so inference does not delay log collection.
            while not ai_results.empty():
                text, generated, evidence_end = ai_results.get_nowait()
                report.update(ai_report=text, ai_generated_at_utc=generated, ai_window_end_utc=evidence_end)
            if not usable:
                report.update(ai_report="No new AI interpretation: the current snapshot has no usable activity records.",
                              ai_generated_at_utc=None, ai_window_end_utc=None)
            if usable and (ai_thread is None or not ai_thread.is_alive()) and (not last_ai_attempt or tick - last_ai_attempt >= AI_INTERVAL_SECONDS):
                last_ai_attempt = tick
                snapshot = json.loads(json.dumps(summary))
                evidence_end = utc(end)
                def run_ai(snapshot=snapshot, evidence_end=evidence_end):
                    try:
                        text = explain(snapshot)
                    except Exception:
                        text = "Local AI is unavailable. Structured network findings are still available. Verify Ollama is running."
                    ai_results.put((text, utc(), evidence_end))
                ai_thread = threading.Thread(target=run_ai, daemon=True)
                ai_thread.start()
            atomic_write(REPORT_PATH, report)
            print(f"{report['generated_at_utc']} | {len(events)} retrieved | {summary['accepted']} accepted | {summary['rejected']} rejected | {summary['skipped']} skipped", flush=True)
        except Exception as exc:
            report.update(collection_status="error", collection_message=str(exc))
            atomic_write(REPORT_PATH, report)
            print(f"Collection error: {exc}", flush=True)
        # Publish completed AI results while waiting for the next AWS poll.
        deadline = tick + POLL_SECONDS
        while time.monotonic() < deadline:
            try:
                text, generated, evidence_end = ai_results.get(timeout=min(1.0, max(0.01, deadline-time.monotonic())))
            except queue.Empty:
                continue
            if report.get("collection_status") == "ok":
                report.update(ai_report=text, ai_generated_at_utc=generated, ai_window_end_utc=evidence_end)
                atomic_write(REPORT_PATH, report)


def load_report(path=REPORT_PATH):
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("summary"), dict):
        raise ValueError("Invalid report format")
    return report


HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloud5hield | Network Intelligence</title>
<style>
:root{color-scheme:dark;--bg:#0b1018;--panel:#111a26;--line:#263449;--text:#e8eef5;--muted:#98a9bd;--cyan:#63d9f3;--green:#38d4a1;--red:#fa7b86;--amber:#f2ba72;--gray:#78879c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}header{border-bottom:1px solid var(--line);background:#0e1520}.shell{max-width:1440px;margin:auto;padding:20px 32px}.header-inner{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}.brand{display:flex;align-items:center;gap:12px}.brand-mark{font-weight:800;font-size:19px;letter-spacing:-1px;color:var(--cyan);background:#102836;border:1px solid #255166;display:grid;place-items:center;width:45px;height:45px;border-radius:12px}.brand h1{font-size:20px;letter-spacing:-.6px;margin:0}.brand small,.muted{color:var(--muted)}.actions{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.pill{display:inline-flex;align-items:center;border:1px solid var(--line);border-radius:99px;padding:5px 10px;font-size:12px;white-space:nowrap}.pill::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--amber);margin-right:7px}.pill.ok::before{background:var(--green)}.pill.error::before{background:var(--red)}button{border:1px solid #36536b;background:#17283b;color:#ccedfa;padding:8px 14px;border-radius:8px;font:inherit;cursor:pointer}button:hover{background:#233c50}button:focus-visible{outline:2px solid var(--cyan);outline-offset:3px}main.shell{padding-top:26px;padding-bottom:32px}.intro{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:18px}.intro h2{font-size:26px;letter-spacing:-.8px;margin:0 0 5px}.intro p{margin:0;color:var(--muted)}.mode{border:1px solid #604e32;color:#ffd392;background:#2a241a;border-radius:7px;padding:7px 11px;font-size:12px;font-weight:650}.notice{padding:11px 13px;background:#172331;border:1px solid #31445b;border-radius:9px;color:#b7cadd;margin-bottom:17px}.notice.error{background:#302024;border-color:#783c45;color:#ffc2c7}.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}.metric,.panel{border:1px solid var(--line);background:var(--panel);border-radius:12px}.metric{padding:15px 17px}.metric label{display:block;color:var(--muted);font-size:12px;letter-spacing:.2px}.metric strong{font-size:31px;font-weight:710;letter-spacing:-1px;line-height:1.4;font-variant-numeric:tabular-nums;display:block}.metric small{display:block;color:var(--muted);font-size:11px}.green{color:var(--green)}.red{color:var(--red)}.amber{color:var(--amber)}.cyan{color:var(--cyan)}.grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px;margin-bottom:14px}.panel{padding:18px;min-width:0}.panel h3{margin:0;font-size:15px;font-weight:650;letter-spacing:.1px}.sub{color:var(--muted);font-size:12px;margin:3px 0 16px}.distribution{display:flex;gap:24px;align-items:center;justify-content:center;flex-wrap:wrap;min-height:182px}.donut{--p1:0%;--p2:0%;width:154px;height:154px;border-radius:50%;background:conic-gradient(var(--green) 0 var(--p1),var(--red) var(--p1) var(--p2),var(--gray) var(--p2) 100%);position:relative;display:grid;place-items:center;flex:none}.donut:before{content:"";position:absolute;inset:17px;background:var(--panel);border-radius:50%}.donut-center{position:relative;text-align:center;line-height:1.25}.donut-center strong{font-size:24px;font-variant-numeric:tabular-nums}.donut-center span{display:block;color:var(--muted);font-size:11px;margin-top:3px}.legend{display:grid;gap:11px;min-width:150px;flex:1;max-width:290px}.legend-item{display:flex;justify-content:space-between;gap:10px;align-items:center}.legend-label{display:flex;align-items:center;gap:8px;color:var(--muted);white-space:nowrap}.swatch{width:9px;height:9px;border-radius:3px;background:var(--gray)}.swatch.accepted{background:var(--green)}.swatch.rejected{background:var(--red)}.legend-item b{font-variant-numeric:tabular-nums}.bars{display:grid;gap:11px;margin:16px 0 4px}.bar-row{display:grid;grid-template-columns:64px minmax(0,1fr) 42px;gap:12px;align-items:center}.port,.number{font-variant-numeric:tabular-nums}.port{font-size:13px;color:#d6e0ed;font-weight:600}.bar-track{height:12px;background:#213044;border-radius:5px;overflow:hidden}.bar-fill{background:linear-gradient(90deg,#258fb4,#59d3ed);height:100%;border-radius:5px}.number{text-align:right;color:var(--muted)}.ml-overview{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;padding-bottom:12px;border-bottom:1px solid var(--line);margin:6px 0 12px}.ml-overview strong{font-size:25px;color:var(--amber);font-variant-numeric:tabular-nums}.mini{display:flex;gap:12px;flex-wrap:wrap;color:var(--muted);font-size:12px}.mini b{color:var(--text)}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px;text-align:left;white-space:nowrap}th{color:var(--muted);font-weight:500;padding:8px 9px;border-bottom:1px solid var(--line)}td{padding:9px;border-bottom:1px solid #223042;font-variant-numeric:tabular-nums}tbody tr:last-child td{border-bottom:0}td.score{color:var(--amber)}.rule-result{padding:13px;background:#162331;border:1px solid #2b4057;border-radius:8px;margin:12px 0;color:var(--muted)}.rule-result b{color:var(--text)}.ai-panel{margin-bottom:14px}.ai-note{color:var(--amber);background:#25221e;border:1px solid #4a4031;border-radius:8px;padding:10px 12px;margin-bottom:14px;font-size:12px}.ai-report{white-space:normal;overflow-wrap:anywhere;font-size:13px;color:#d4dfea}.ai-report h4{font-size:14px;color:var(--cyan);margin:17px 0 5px}.ai-report p{margin:7px 0}.ai-report ul{margin:6px 0;padding-left:20px}.ai-report li{margin:5px 0}footer{font-size:12px;color:var(--muted);text-align:center;padding-top:5px}.hidden{display:none!important}@media(max-width:960px){.shell{padding:18px}.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.grid{grid-template-columns:1fr}}@media(max-width:460px){.shell{padding:14px}.intro h2{font-size:22px}.metric strong{font-size:25px}.metric{padding:13px}.panel{padding:14px}.distribution{justify-content:flex-start}.brand h1{font-size:18px}.actions{gap:8px}.bar-row{grid-template-columns:48px minmax(0,1fr) 33px;gap:8px}}
</style>
</head>
<body>
<header><div class="shell header-inner"><div class="brand"><div class="brand-mark" aria-hidden="true">C5</div><div><h1>Cloud5hield</h1><small>Network Intelligence Center</small></div></div><div class="actions"><span class="pill" id="status" role="status">Starting collector</span><button id="refresh" type="button">Reload report</button></div></div></header>
<main class="shell">
<div class="intro"><div><h2>Network overview</h2><p id="generated">Loading saved analysis…</p></div><span class="mode" id="mode">Rolling AWS monitor</span></div>
<div id="notice" class="notice" role="status">Waiting for the local analyzer report.</div>
<div id="dashboard" class="hidden">
<section class="cards" aria-label="Flow summary">
<div class="metric"><label>Retrieved records</label><strong id="total">—</strong><small>Current rolling window</small></div>
<div class="metric"><label>Accepted records</label><strong class="green" id="accepted">—</strong><small id="accepted-caption">Share of usable records</small></div>
<div class="metric"><label>Rejected records</label><strong class="red" id="rejected">—</strong><small id="rejected-caption">Share of usable records</small></div>
<div class="metric"><label>ML anomalous windows</label><strong class="amber" id="anomalies">—</strong><small id="anomaly-caption">Fixed historical baseline</small></div>
</section>
<div class="grid">
<section class="panel"><h3>Flow disposition</h3><p class="sub">All retrieved records, including those skipped by the parser</p><div class="distribution"><div class="donut" id="donut" role="img" aria-label="Flow disposition"><div class="donut-center"><strong id="donut-total">—</strong><span>records</span></div></div><div class="legend"><div class="legend-item"><span class="legend-label"><i class="swatch accepted"></i>Accepted</span><b id="legend-a">—</b></div><div class="legend-item"><span class="legend-label"><i class="swatch rejected"></i>Rejected</span><b id="legend-r">—</b></div><div class="legend-item"><span class="legend-label"><i class="swatch"></i>Skipped</span><b id="legend-s">—</b></div></div></div></section>
<section class="panel"><h3>Top rejected TCP destination ports</h3><p class="sub">Counted from flow records; port numbers do not establish running services</p><div class="bars" id="bars"></div></section>
</div>
<div class="grid">
<section class="panel"><h3>ML anomaly analysis</h3><p class="sub" id="ml-status">Isolation Forest · fixed historical baseline</p><div class="ml-overview"><div><strong id="ml-rate">—</strong><div class="muted">Evaluation windows flagged</div></div><div class="mini"><span>Train <b id="ml-train">—</b></span><span>Evaluate <b id="ml-eval">—</b></span></div></div><div class="table-wrap"><table><thead><tr><th>Window (UTC)</th><th>Accept</th><th>Reject</th><th>Score</th></tr></thead><tbody id="ml-rows"></tbody></table></div><p class="sub" style="margin:12px 0 0">Negative scores indicate flagged statistical outliers, not attack probabilities.</p></section>
<section class="panel"><h3>Rule-based findings</h3><p class="sub">Possible multi-port probing · fixed five-minute windows</p><div class="rule-result"><b id="rule-count">—</b><div id="rule-caption"></div></div><div id="rule-details"></div><p class="sub" style="margin:12px 0 0">No matching rule does not establish that the network is safe. Source and destination IPs are kept out of this report.</p></section>
</div>
<section class="panel ai-panel"><h3>AI security analyst</h3><p class="sub">Qwen3 · local interpretation of a collected snapshot</p><p class="sub" id="ai-time">Waiting for AI interpretation</p><div class="ai-note">AI-generated interpretation can contain mistakes. Verify conclusions against the structured findings and original evidence above. This dashboard takes no automatic security actions.</div><div class="ai-report" id="ai-report"></div></section>
</div>
<footer>Local dashboard · Checks report every 10 seconds · AWS collector polls every 60 seconds · AWS usage charges may still apply</footer>
</main>
<script>
'use strict';
const $=id=>document.getElementById(id);const nf=new Intl.NumberFormat('en-US');
const fmt=n=>Number.isFinite(n)?nf.format(n):'—';
const pct=(n,d)=>d>0?(100*n/d).toFixed(1)+'%':'—';
const el=(tag,cls,text)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(text!==undefined)x.textContent=text;return x;};
function renderAI(value){const root=$('ai-report');root.replaceChildren();if(typeof value!=='string'||!value.trim()){root.append(el('p','muted','No AI interpretation saved.'));return;}let list=null;for(const line of value.split(/\r?\n/)){const trimmed=line.trim();if(!trimmed){list=null;continue;}const text=trimmed.replace(/\*\*/g,'').replace(/^#+\s*/,'');if(/^[-*]\s/.test(text)){if(!list){list=el('ul');root.append(list);}list.append(el('li','',text.replace(/^[-*]\s+/,'')));}else{list=null;const heading=(/^\*\*[^*]+\*\*\s*$/.test(trimmed)||/^#+\s/.test(trimmed));root.append(el(heading?'h4':'p','',text));}}}
function render(report){const s=report.summary;const m=s.machine_learning||{};const accepted=s.accepted,rejected=s.rejected,skipped=s.skipped,total=s.records_retrieved;const usable=accepted+rejected;const hasML=Number.isInteger(m.anomalies_detected)&&Number.isInteger(m.evaluation_windows);$('dashboard').classList.remove('hidden');$('mode').textContent=report.mode||'Saved analysis';$('generated').textContent=report.window_start_utc&&report.window_end_utc?'Collection window: '+report.window_start_utc.replace('T',' ').replace('Z','')+' – '+report.window_end_utc.replace('T',' ').replace('Z','')+' UTC | Last successful poll: '+(report.generated_at_utc||'Unknown'):'Waiting for the first AWS collection…';$('total').textContent=fmt(total);$('accepted').textContent=fmt(accepted);$('rejected').textContent=fmt(rejected);$('anomalies').textContent=hasML?fmt(m.anomalies_detected):'—';$('accepted-caption').textContent=pct(accepted,usable)+' of usable records';$('rejected-caption').textContent=pct(rejected,usable)+' of usable records';$('anomaly-caption').textContent=hasML?fmt(m.evaluation_windows)+' evaluation windows':'ML evaluation unavailable';$('donut-total').textContent=fmt(total);$('legend-a').textContent=fmt(accepted);$('legend-r').textContent=fmt(rejected);$('legend-s').textContent=fmt(skipped);const sum=accepted+rejected+skipped;$('donut').style.setProperty('--p1',sum?100*accepted/sum+'%':'0%');$('donut').style.setProperty('--p2',sum?100*usable/sum+'%':'0%');$('donut').setAttribute('aria-label',fmt(accepted)+' accepted, '+fmt(rejected)+' rejected, '+fmt(skipped)+' skipped');const bars=$('bars');bars.replaceChildren();const ports=(Array.isArray(s.top_rejected_tcp_ports)?s.top_rejected_tcp_ports:[]).filter(p=>Array.isArray(p)&&Number.isFinite(p[1])&&p[1]>=0);const max=Math.max(1,...ports.map(p=>p[1]));for(const [port,count] of ports){const row=el('div','bar-row');const track=el('div','bar-track');const fill=el('div','bar-fill');fill.style.width=(100*count/max)+'%';track.append(fill);row.append(el('span','port',String(port)),track,el('span','number',fmt(count)));bars.append(row);}if(!ports.length)bars.append(el('p','muted','No rejected TCP destination ports in this report.'));$('ml-status').textContent=(m.algorithm||'Isolation Forest')+' · '+(m.status||'Not available');$('ml-rate').textContent=hasML?pct(m.anomalies_detected,m.evaluation_windows):'—';$('ml-train').textContent=fmt(m.training_windows);$('ml-eval').textContent=fmt(m.evaluation_windows);const table=$('ml-rows');table.replaceChildren();const anomalies=Array.isArray(m.top_anomalies)?m.top_anomalies:[];for(const a of anomalies){const row=el('tr');row.append(el('td','',String(a.window_utc||'Unknown').replace('T',' ').replace('+00:00','').replace('Z','')),el('td','',fmt(a.accepted_records)),el('td','',fmt(a.rejected_records)),el('td','score',Number.isFinite(a.anomaly_score)?a.anomaly_score.toFixed(3):'—'));table.append(row);}if(!anomalies.length){const row=el('tr');const cell=el('td','muted',hasML?'No flagged windows shown.':'No ML results available.');cell.colSpan=4;row.append(cell);table.append(row);}const probes=Array.isArray(s.possible_port_probing)?s.possible_port_probing:null;$('rule-count').textContent=probes?fmt(probes.length)+' pattern matches':'Rule results unavailable';$('rule-caption').textContent=probes&&probes.length?'Possible probing patterns require review.':probes?'No records met the configured probing rule in this sample.':'Run the analyzer with rule detection enabled.';const ruleDetails=$('rule-details');ruleDetails.replaceChildren();if(probes){for(const p of probes.slice(0,8)){const item=el('div','rule-result');item.append(el('b','',String(p.window_utc||'Unknown time')),el('div','',fmt(p.rejected_records)+' rejected records'),el('div','', 'Destination ports: '+(Array.isArray(p.unique_ports)?p.unique_ports.join(', '):'—')));ruleDetails.append(item);}if(probes.length>8)ruleDetails.append(el('p','muted','Showing the first 8 of '+fmt(probes.length)+' matches.'));}renderAI(report.ai_report);$('ai-time').textContent=report.ai_generated_at_utc?'AI generated: '+report.ai_generated_at_utc+' · Evidence window ended: '+report.ai_window_end_utc+(report.ai_window_end_utc!==report.window_end_utc?' · Earlier snapshot':''):'AI interpretation not yet available for a usable snapshot.';const state=report.collection_status||'waiting';$('notice').className='notice'+(state==='error'?' error':'');$('status').className='pill'+(state==='ok'?' ok':state==='error'?' error':'');if(state==='waiting'){$('dashboard').classList.add('hidden');$('status').textContent='Starting collector';$('notice').textContent=report.collection_message||'Waiting for AWS logs.';}else if(state==='error'){if(!report.window_end_utc)$('dashboard').classList.add('hidden');$('status').textContent='Collection error';$('notice').textContent=(report.collection_message||'Could not retrieve AWS logs.')+(report.window_end_utc?' Showing the last successful snapshot, not current data.':'');}else if(state==='no_data'){$('status').textContent='No usable data';$('notice').textContent='No usable ACCEPT or REJECT records in this rolling window. The servers may be stopped, traffic may be absent, or log delivery may be delayed. This is not a clean bill of health.';}else{$('status').textContent='Collector running';$('notice').textContent=(s.sample_limited?'Sample cap reached; some records may be missing. ':'')+'Rolling 20-minute window ending 5 minutes ago. AWS log delivery can take longer. Values are snapshot counts, not cumulative totals.';}}
let loading=false;let lastBody='';async function reload(){if(loading)return;loading=true;$('refresh').disabled=true;try{const response=await fetch('/api/report',{cache:'no-store'});if(!response.ok)throw new Error(response.status===404?'Report file not found. Run analyzer.py first.':'Unable to read report. Wait for the analyzer to finish and reload.');const body=await response.text();if(body!==lastBody||$('status').classList.contains('error')){render(JSON.parse(body));lastBody=body;}}catch(error){$('status').className='pill error';$('status').textContent='Report unavailable';$('notice').className='notice error';$('notice').textContent=error.message+($('dashboard').classList.contains('hidden')?'':' Previous values are still displayed; they are not current.');}finally{loading=false;$('refresh').disabled=false;}}
$('refresh').addEventListener('click',reload);reload();setInterval(reload,10000);
</script>
</body></html>'''


DENIED_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access denied | Cloud5hield</title>
<style>
:root{color-scheme:dark;--bg:#0b1018;--panel:#111a26;--line:#263449;--text:#e8eef5;--muted:#98a9bd;--cyan:#63d9f3;--red:#fa7b86}
*{box-sizing:border-box}
body{margin:0;min-height:100dvh;display:flex;flex-direction:column;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
header{background:#0e1520;border-bottom:1px solid var(--line)}
.shell{width:min(100%,1440px);margin:auto;padding:20px 32px}
.brand{display:flex;align-items:center;gap:12px}
.brand-mark{color:var(--cyan);font-size:19px;font-weight:800;letter-spacing:-1px;background:#102836;border:1px solid #255166;width:45px;height:45px;display:grid;place-items:center;border-radius:12px}
.brand strong{display:block;font-size:20px;letter-spacing:-.6px}
.brand small{color:var(--muted)}
main{flex:1;width:100%;display:grid;place-items:center;padding:48px 24px;position:relative;background:radial-gradient(ellipse at center,#132332 0%,#0b1018 67%)}
.panel{position:relative;width:min(100%,580px);padding:46px 42px;text-align:center;background:linear-gradient(155deg,#14212e,#101923);border:1px solid #314358;border-radius:20px;box-shadow:0 24px 80px #050a1280}
.lock{position:relative;display:grid;place-items:center;margin:0 auto 24px;width:80px;height:80px;border-radius:24px;background:#192d3c;border:1px solid #345568}
.lock-body{width:33px;height:27px;border:2px solid var(--cyan);border-radius:6px;position:relative;top:8px}
.lock-body:before{content:"";position:absolute;left:6px;right:6px;top:-20px;height:19px;border:2px solid var(--cyan);border-radius:12px 12px 0 0;border-bottom:0}
.lock-body:after{content:"";position:absolute;width:4px;height:9px;border-radius:2px;background:var(--cyan);left:calc(50% - 2px);top:8px}
.code{font-size:clamp(58px,13vw,100px);font-weight:780;line-height:1.03;letter-spacing:-.08em;color:var(--text);margin:12px 0}
h1{margin:0;font-size:clamp(25px,5vw,34px);letter-spacing:-.035em}
p{max-width:390px;color:var(--muted);margin:14px auto 0}
.status{display:inline-flex;align-items:center;gap:8px;color:#ffc4c9;background:#3a2029;border:1px solid #6d3543;padding:6px 13px;border-radius:999px;font-size:12px;font-weight:650;letter-spacing:.04em}
.status:before{content:"";width:7px;height:7px;background:var(--red);border-radius:50%}
footer{border-top:1px solid var(--line);text-align:center;color:var(--muted);padding:18px 24px;font-size:12px}
@media(max-width:480px){.shell{padding:16px 20px}.panel{padding:32px 24px}main{padding:32px 16px}}
</style>
</head>
<body>
<header><div class="shell"><div class="brand"><div class="brand-mark" aria-hidden="true">C5</div><div><strong>Cloud5hield</strong><small>Network Intelligence Center</small></div></div></div></header>
<main><section class="panel" aria-labelledby="title">
<div class="lock" aria-hidden="true"><span class="lock-body"></span></div>
<div class="status">RESTRICTED ACCESS</div>
<div class="code">403</div>
<h1 id="title">Access denied</h1>
<p>You do not have permission to access this server. This resource is restricted to authorized users.</p>
</section></main>
<footer>Cloud5hield &middot; Network Intelligence Center</footer>
</body></html>"""


def create_app():
    from flask import Flask, Response, jsonify, request, abort
    app = Flask(__name__)
    app.config["TRUSTED_HOSTS"] = ["cloud5hield.com", "localhost", "127.0.0.1"]

    @app.before_request
    def restrict_to_local_peer():
        # Check the directly connected peer, never user-supplied forwarded IP headers.
        # The app still listens only on IPv4 loopback, not the local network.
        try:
            peer_is_local = ip_address(request.remote_addr).is_loopback
        except (ValueError, TypeError):
            peer_is_local = False
        if not peer_is_local:
            abort(403)


    @app.get("/")
    def index():
        return Response(HTML, mimetype="text/html")

    @app.get("/access-denied")
    @app.errorhandler(403)
    def access_denied(error=None):
        return Response(DENIED_HTML, status=403, mimetype="text/html")

    @app.get("/api/report")
    def api_report():
        try:
            report = load_report()
        except FileNotFoundError:
            report = {"collection_status": "waiting", "mode": "Rolling AWS monitor", "summary": empty_summary(), "ai_report": ""}
        except (OSError, ValueError):
            return jsonify({"error": "Report unavailable"}), 503
        return jsonify(report)

    @app.after_request
    def protect(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        return response
    return app


if __name__ == "__main__":
    # Prevent an old saved report from appearing as a current collection.
    atomic_write(REPORT_PATH, {"mode": "Rolling AWS monitor", "collection_status": "waiting",
                               "summary": empty_summary(), "ai_report": ""})
    print("Cloud5hield live monitor: http://cloud5hield.com", flush=True)
    print("Read-only AWS collection. Press Ctrl+C to stop.", flush=True)
    threading.Thread(target=worker, daemon=True).start()
    create_app().run(host="127.0.0.1", port=80, debug=False, use_reloader=False)
