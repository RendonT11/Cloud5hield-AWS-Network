r"""Cloud5hield's local, read-only network intelligence dashboard.

Run from the project folder with its virtual environment:
    .\.venv\Scripts\python.exe dashboard.py

The analyzer writes report.local.json beside this file. This dashboard only
reads that file; it does not connect to AWS or execute AI-suggested actions.
"""
from pathlib import Path
import json

REPORT_PATH = Path(__file__).resolve().with_name("report.local.json")


def load_report(path=REPORT_PATH):
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("summary"), dict):
        raise ValueError("Invalid report format")
    summary = report["summary"]
    for field in ("records_retrieved", "accepted", "rejected", "skipped"):
        if type(summary.get(field)) is not int or summary[field] < 0:
            raise ValueError("Invalid flow count")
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
<header><div class="shell header-inner"><div class="brand"><div class="brand-mark" aria-hidden="true">C5</div><div><h1>Cloud5hield</h1><small>Network Intelligence Center</small></div></div><div class="actions"><span class="pill" id="status" role="status">Waiting for report</span><button id="refresh" type="button">Reload report</button></div></div></header>
<main class="shell">
<div class="intro"><div><h2>Network overview</h2><p id="generated">Loading saved analysis…</p></div><span class="mode" id="mode">Historical analysis</span></div>
<div id="notice" class="notice" role="status">Waiting for the local analyzer report.</div>
<div id="dashboard" class="hidden">
<section class="cards" aria-label="Flow summary">
<div class="metric"><label>Retrieved records</label><strong id="total">—</strong><small>Current report sample</small></div>
<div class="metric"><label>Accepted records</label><strong class="green" id="accepted">—</strong><small id="accepted-caption">Share of usable records</small></div>
<div class="metric"><label>Rejected records</label><strong class="red" id="rejected">—</strong><small id="rejected-caption">Share of usable records</small></div>
<div class="metric"><label>ML anomalous windows</label><strong class="amber" id="anomalies">—</strong><small id="anomaly-caption">Historical evaluation</small></div>
</section>
<div class="grid">
<section class="panel"><h3>Flow disposition</h3><p class="sub">All retrieved records, including those skipped by the parser</p><div class="distribution"><div class="donut" id="donut" role="img" aria-label="Flow disposition"><div class="donut-center"><strong id="donut-total">—</strong><span>records</span></div></div><div class="legend"><div class="legend-item"><span class="legend-label"><i class="swatch accepted"></i>Accepted</span><b id="legend-a">—</b></div><div class="legend-item"><span class="legend-label"><i class="swatch rejected"></i>Rejected</span><b id="legend-r">—</b></div><div class="legend-item"><span class="legend-label"><i class="swatch"></i>Skipped</span><b id="legend-s">—</b></div></div></div></section>
<section class="panel"><h3>Top rejected TCP destination ports</h3><p class="sub">Counted from flow records; port numbers do not establish running services</p><div class="bars" id="bars"></div></section>
</div>
<div class="grid">
<section class="panel"><h3>ML anomaly analysis</h3><p class="sub" id="ml-status">Isolation Forest · historical evaluation</p><div class="ml-overview"><div><strong id="ml-rate">—</strong><div class="muted">Evaluation windows flagged</div></div><div class="mini"><span>Train <b id="ml-train">—</b></span><span>Evaluate <b id="ml-eval">—</b></span></div></div><div class="table-wrap"><table><thead><tr><th>Window (UTC)</th><th>Accept</th><th>Reject</th><th>Score</th></tr></thead><tbody id="ml-rows"></tbody></table></div><p class="sub" style="margin:12px 0 0">Negative scores indicate flagged statistical outliers, not attack probabilities.</p></section>
<section class="panel"><h3>Rule-based findings</h3><p class="sub">Possible multi-port probing · fixed five-minute windows</p><div class="rule-result"><b id="rule-count">—</b><div id="rule-caption"></div></div><div id="rule-details"></div><p class="sub" style="margin:12px 0 0">No matching rule does not establish that the network is safe. Source and destination IPs are kept out of this report.</p></section>
</div>
<section class="panel ai-panel"><h3>AI security analyst</h3><p class="sub">Qwen3 · local interpretation of the saved report</p><div class="ai-note">AI-generated interpretation can contain mistakes. Verify conclusions against the structured findings and original evidence above. This dashboard takes no automatic security actions.</div><div class="ai-report" id="ai-report"></div></section>
</div>
<footer>Local dashboard · Reads report.local.json every 10 seconds · No AWS changes or AI API charges from this page</footer>
</main>
<script>
'use strict';
const $=id=>document.getElementById(id);const nf=new Intl.NumberFormat('en-US');
const fmt=n=>Number.isFinite(n)?nf.format(n):'—';
const pct=(n,d)=>d>0?(100*n/d).toFixed(1)+'%':'—';
const el=(tag,cls,text)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(text!==undefined)x.textContent=text;return x;};
function renderAI(value){const root=$('ai-report');root.replaceChildren();if(typeof value!=='string'||!value.trim()){root.append(el('p','muted','No AI interpretation saved.'));return;}let list=null;for(const line of value.split(/\r?\n/)){const trimmed=line.trim();if(!trimmed){list=null;continue;}const text=trimmed.replace(/\*\*/g,'').replace(/^#+\s*/,'');if(/^[-*]\s/.test(text)){if(!list){list=el('ul');root.append(list);}list.append(el('li','',text.replace(/^[-*]\s+/,'')));}else{list=null;const heading=(/^\*\*[^*]+\*\*\s*$/.test(trimmed)||/^#+\s/.test(trimmed));root.append(el(heading?'h4':'p','',text));}}}
function render(report){const s=report.summary;const m=s.machine_learning||{};const accepted=s.accepted,rejected=s.rejected,skipped=s.skipped,total=s.records_retrieved;const usable=accepted+rejected;const hasML=Number.isInteger(m.anomalies_detected)&&Number.isInteger(m.evaluation_windows);$('dashboard').classList.remove('hidden');$('mode').textContent=report.mode||'Saved analysis';$('generated').textContent='Report generated: '+(report.generated_at_utc||'Unknown')+' (UTC)';$('total').textContent=fmt(total);$('accepted').textContent=fmt(accepted);$('rejected').textContent=fmt(rejected);$('anomalies').textContent=hasML?fmt(m.anomalies_detected):'—';$('accepted-caption').textContent=pct(accepted,usable)+' of usable records';$('rejected-caption').textContent=pct(rejected,usable)+' of usable records';$('anomaly-caption').textContent=hasML?fmt(m.evaluation_windows)+' evaluation windows':'ML evaluation unavailable';$('donut-total').textContent=fmt(total);$('legend-a').textContent=fmt(accepted);$('legend-r').textContent=fmt(rejected);$('legend-s').textContent=fmt(skipped);const sum=accepted+rejected+skipped;$('donut').style.setProperty('--p1',sum?100*accepted/sum+'%':'0%');$('donut').style.setProperty('--p2',sum?100*usable/sum+'%':'0%');$('donut').setAttribute('aria-label',fmt(accepted)+' accepted, '+fmt(rejected)+' rejected, '+fmt(skipped)+' skipped');const bars=$('bars');bars.replaceChildren();const ports=(Array.isArray(s.top_rejected_tcp_ports)?s.top_rejected_tcp_ports:[]).filter(p=>Array.isArray(p)&&Number.isFinite(p[1])&&p[1]>=0);const max=Math.max(1,...ports.map(p=>p[1]));for(const [port,count] of ports){const row=el('div','bar-row');const track=el('div','bar-track');const fill=el('div','bar-fill');fill.style.width=(100*count/max)+'%';track.append(fill);row.append(el('span','port',String(port)),track,el('span','number',fmt(count)));bars.append(row);}if(!ports.length)bars.append(el('p','muted','No rejected TCP destination ports in this report.'));$('ml-status').textContent=(m.algorithm||'Isolation Forest')+' · '+(m.status||'Not available');$('ml-rate').textContent=hasML?pct(m.anomalies_detected,m.evaluation_windows):'—';$('ml-train').textContent=fmt(m.training_windows);$('ml-eval').textContent=fmt(m.evaluation_windows);const table=$('ml-rows');table.replaceChildren();const anomalies=Array.isArray(m.top_anomalies)?m.top_anomalies:[];for(const a of anomalies){const row=el('tr');row.append(el('td','',String(a.window_utc||'Unknown').replace('T',' ').replace('+00:00','').replace('Z','')),el('td','',fmt(a.accepted_records)),el('td','',fmt(a.rejected_records)),el('td','score',Number.isFinite(a.anomaly_score)?a.anomaly_score.toFixed(3):'—'));table.append(row);}if(!anomalies.length){const row=el('tr');const cell=el('td','muted',hasML?'No flagged windows shown.':'No ML results available.');cell.colSpan=4;row.append(cell);table.append(row);}const probes=Array.isArray(s.possible_port_probing)?s.possible_port_probing:null;$('rule-count').textContent=probes?fmt(probes.length)+' pattern matches':'Rule results unavailable';$('rule-caption').textContent=probes&&probes.length?'Possible probing patterns require review.':probes?'No records met the configured probing rule in this sample.':'Run the analyzer with rule detection enabled.';const ruleDetails=$('rule-details');ruleDetails.replaceChildren();if(probes){for(const p of probes.slice(0,8)){const item=el('div','rule-result');item.append(el('b','',String(p.window_utc||'Unknown time')),el('div','',fmt(p.rejected_records)+' rejected records'),el('div','', 'Destination ports: '+(Array.isArray(p.unique_ports)?p.unique_ports.join(', '):'—')));ruleDetails.append(item);}if(probes.length>8)ruleDetails.append(el('p','muted','Showing the first 8 of '+fmt(probes.length)+' matches.'));}renderAI(report.ai_report);$('notice').className='notice';$('notice').textContent=(s.sample_limited?'Sample cap reached; report does not represent every record. ':'This is a saved analysis, not a full packet capture. ')+ 'Historical mode: rerun analyzer.py to collect another report. No continuous AWS collection is running.';$('status').className='pill ok';$('status').textContent='Report loaded';}
let loading=false;let lastBody='';async function reload(){if(loading)return;loading=true;$('refresh').disabled=true;try{const response=await fetch('/api/report',{cache:'no-store'});if(!response.ok)throw new Error(response.status===404?'Report file not found. Run analyzer.py first.':'Unable to read report. Wait for the analyzer to finish and reload.');const body=await response.text();if(body!==lastBody||$('status').classList.contains('error')){render(JSON.parse(body));lastBody=body;}}catch(error){$('status').className='pill error';$('status').textContent='Report unavailable';$('notice').className='notice error';$('notice').textContent=error.message+($('dashboard').classList.contains('hidden')?'':' Previous values are still displayed; they are not current.');}finally{loading=false;$('refresh').disabled=false;}}
$('refresh').addEventListener('click',reload);reload();setInterval(reload,10000);
</script>
</body></html>'''


def create_app(report_path=REPORT_PATH):
    from flask import Flask, Response, jsonify

    app = Flask(__name__)

    @app.get("/")
    def index():
        return Response(HTML, mimetype="text/html")

    @app.get("/api/report")
    def api_report():
        try:
            return jsonify(load_report(report_path))
        except FileNotFoundError:
            return jsonify({"error": "Report not found"}), 404
        except (OSError, ValueError):
            return jsonify({"error": "Report unavailable"}), 503

    @app.after_request
    def protect_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        return response

    return app


if __name__ == "__main__":
    print("Cloud5hield dashboard: http://127.0.0.1:5000")
    print("Reads report.local.json only. Press Ctrl+C to stop.")
    create_app().run(host="127.0.0.1", port=5000, debug=False)
