r"""Cloud5hield Home — local IPv4 device inventory for the user's own LAN.

Run on Windows: .\.venv\Scripts\python.exe home_monitor.py
Open http://cloud5hield.com/ (existing Windows hosts entry).
The server accepts loopback connections only. No AWS, external geolocation,
router configuration changes, packet capture, port scans, or port forwarding.
Once per 120 seconds, it checks the confirmed Ethernet subnet and sends one
short ICMP echo per usable address, with at most eight concurrent probes.
Windows neighbor-cache evidence complements ICMP; discovery is best effort.
"""
import concurrent.futures
import copy
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_interface, ip_network
import json
from pathlib import Path
import re
import subprocess
import threading
import time
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent
INVENTORY = BASE / "home_inventory.local.json"
NETWORK = ip_network("192.168.1.0/24")
GATEWAY = ip_address("192.168.1.1")
ADAPTER = "Ethernet"
ROUTER_MODEL = "Spectrum SBE1V1K"
SCAN_SECONDS = 120
PING_WORKERS = 8
HOSTS = {"cloud5hield.com", "cloud5hield.com:80", "localhost",
         "localhost:80", "127.0.0.1", "127.0.0.1:80"}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_mac(value):
    raw = re.sub(r"[:-]", "", str(value or "")).upper()
    if not re.fullmatch(r"[0-9A-F]{12}", raw):
        return None
    if raw == "000000000000" or int(raw[:2], 16) & 1:
        return None
    return ":".join(raw[i:i+2] for i in range(0, 12, 2))


def valid_ip(value):
    try:
        addr = ip_address(value)
        return addr.version == 4 and addr in NETWORK and addr not in (
            NETWORK.network_address, NETWORK.broadcast_address)
    except (ValueError, TypeError):
        return False


def powershell_json(script):
    cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
           "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); " + script]
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8-sig",
                            errors="replace", timeout=20, creationflags=NO_WINDOW)
    if result.returncode:
        # Avoid leaking detailed device/driver output into pages.
        raise RuntimeError("Windows network query failed; check the Ethernet adapter.")
    return json.loads(result.stdout)


def get_config():
    data = powershell_json(
        "$a=Get-NetAdapter -Name 'Ethernet'; "
        "$ips=@(Get-NetIPAddress -InterfaceAlias 'Ethernet' -AddressFamily IPv4 | "
        "ForEach-Object { [PSCustomObject]@{ip=$_.IPAddress; prefix=$_.PrefixLength} }); "
        "$g=@(Get-NetRoute -InterfaceAlias 'Ethernet' -DestinationPrefix '0.0.0.0/0' | "
        "ForEach-Object { $_.NextHop }); "
        "[PSCustomObject]@{mac=$a.MacAddress; ips=$ips; gateways=$g; status=$a.Status.ToString()} | "
        "ConvertTo-Json -Depth 5 -Compress")
    if data.get("status") != "Up":
        raise RuntimeError("Ethernet is not connected. No network probes were sent.")
    candidates = []
    for item in data.get("ips", []):
        try:
            iface = ip_interface(f"{item['ip']}/{item['prefix']}")
            if iface.network == NETWORK and valid_ip(str(iface.ip)):
                candidates.append(str(iface.ip))
        except (KeyError, ValueError, TypeError):
            continue
    if len(candidates) != 1 or str(GATEWAY) not in data.get("gateways", []):
        raise RuntimeError("Ethernet subnet or gateway changed. Discovery paused to avoid probing another network.")
    mac = normalize_mac(data.get("mac"))
    if not mac:
        raise RuntimeError("Could not identify the Ethernet adapter's MAC address.")
    return {"ip": candidates[0], "mac": mac}


def ping_one(host):
    if not valid_ip(host):
        return False
    try:
        result = subprocess.run(["ping.exe", "-4", "-n", "1", "-w", "450", host],
                                capture_output=True, text=True, errors="replace",
                                timeout=3, creationflags=NO_WINDOW)
        # On English Windows, a positive IPv4 echo includes TTL=.
        # An ICMP-unreachable response alone is not a positive result.
        return result.returncode == 0 and "ttl=" in result.stdout.lower()
    except (subprocess.TimeoutExpired, OSError):
        return False


def get_neighbors():
    records = powershell_json(
        "$n=@(Get-NetNeighbor -InterfaceAlias 'Ethernet' -AddressFamily IPv4 | "
        "ForEach-Object { [PSCustomObject]@{ip=$_.IPAddress; mac=$_.LinkLayerAddress; "
        "state=$_.State.ToString()} }); ConvertTo-Json -InputObject $n -Compress -Depth 3")
    if isinstance(records, dict):
        records = [records]
    return records or []


def build_observations(config, neighbors, replies):
    observed = {}
    priorities = {"self": 4, "icmp reply": 3, "reachable neighbor": 2, "cached neighbor": 1}
    def add(ip, mac, evidence, label=""):
        if not valid_ip(ip) or not mac:
            return
        key = mac
        item = {"mac": mac, "ip": ip, "evidence": evidence, "suggested_label": label}
        if key not in observed or priorities[evidence] > priorities[observed[key]["evidence"]]:
            observed[key] = item
    add(config["ip"], config["mac"], "self", "This PC")
    for row in neighbors:
        ip = row.get("ip")
        mac = normalize_mac(row.get("mac"))
        if not valid_ip(ip) or not mac:
            continue
        state = str(row.get("state", "")).lower()
        if state in ("unreachable", "incomplete", "invalid"):
            continue
        if ip in replies:
            evidence = "icmp reply"
        elif state == "reachable":
            evidence = "reachable neighbor"
        elif state in ("stale", "delay", "probe", "permanent"):
            evidence = "cached neighbor"
        else:
            continue
        add(ip, mac, evidence, "Likely router" if ip == str(GATEWAY) else "")
    return observed


def discover():
    config = get_config()  # fail closed on network changes
    targets = [str(addr) for addr in NETWORK.hosts() if str(addr) != config["ip"]]
    with concurrent.futures.ThreadPoolExecutor(max_workers=PING_WORKERS) as pool:
        checks = pool.map(ping_one, targets)
        replies = {addr for addr, ok in zip(targets, checks) if ok}
    # Stop if the adapter changed while the sweep was running.
    if get_config() != config:
        raise RuntimeError("Network changed during discovery. Results were discarded.")
    observations = build_observations(config, get_neighbors(), replies)
    unmatched_replies = len(replies - {item["ip"] for item in observations.values()})
    return config, observations, unmatched_replies


def atomic_write(path, payload):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    for attempt in range(4):
        try:
            tmp.replace(path)
            return
        except PermissionError:
            if attempt == 3:
                raise
            time.sleep(.1)


class Inventory:
    def __init__(self, path=INVENTORY):
        self.path = path
        self.lock = threading.RLock()
        if path.exists():
            obj = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(obj, dict) or obj.get("schema") != 1 or not isinstance(obj.get("devices"), dict) or not isinstance(obj.get("events"), list):
                raise ValueError("Inventory file is invalid. Back it up before restarting.")
            self.data = obj
        else:
            self.data = {"schema": 1, "devices": {}, "events": []}
        self.status = "waiting"
        self.message = "Preparing first discovery scan."
        self.last_scan = None
        self.current_ip = None
        self.unmatched_replies = 0

    @staticmethod
    def event(data, kind, device, message, when):
        data["events"].append({"at": when, "type": kind, "mac": device["mac"],
                               "message": message})
        data["events"] = data["events"][-500:]

    def mark_scanning(self):
        with self.lock:
            self.status = "scanning"
            self.message = "Checking the confirmed home Ethernet network."

    def mark_error(self, message):
        with self.lock:
            self.status = "error"
            self.message = str(message)[:250]

    def apply_scan(self, config, observations, unmatched_replies=0):
        timestamp = now()
        with self.lock:
            data = copy.deepcopy(self.data)
            first_scan = not data["devices"]
            for dev in data["devices"].values():
                dev["observation"] = "not observed"
            for mac, item in observations.items():
                confirmed = item["evidence"] != "cached neighbor"
                if mac not in data["devices"]:
                    dev = {"mac": mac, "ip": item["ip"], "label": item["suggested_label"],
                           "trusted": item["evidence"] == "self",
                           "first_observed": timestamp, "last_confirmed": None,
                           "last_observed": timestamp, "observation": item["evidence"]}
                    data["devices"][mac] = dev
                    if item["evidence"] != "self":
                        kind = ("Initial inventory" if first_scan else
                                "New device" if confirmed else "New cached device")
                        self.event(data, kind, dev,
                                   f"{item['ip']} appeared in the inventory. Review its identity.", timestamp)
                else:
                    dev = data["devices"][mac]
                    previous_ip = dev["ip"]
                    if confirmed and previous_ip != item["ip"]:
                        self.event(data, "IP changed", dev,
                                   f"Address changed from {previous_ip} to {item['ip']}.", timestamp)
                    dev.update(ip=item["ip"], last_observed=timestamp, observation=item["evidence"])
                if confirmed:
                    dev["last_confirmed"] = timestamp
            atomic_write(self.path, data)
            self.data = data
            self.current_ip = config["ip"]
            self.unmatched_replies = unmatched_replies
            self.last_scan = timestamp
            self.status = "ok"
            self.message = "Discovery complete. Cached and missed devices are not confirmed offline."

    def update_device(self, mac, label, trusted):
        if not isinstance(mac, str) or not isinstance(label, str) or len(label) > 64 or type(trusted) is not bool:
            raise ValueError("Invalid device update.")
        label = label.strip()
        with self.lock:
            if mac not in self.data["devices"]:
                raise KeyError(mac)
            data = copy.deepcopy(self.data)
            dev = data["devices"][mac]
            changed = dev["trusted"] != trusted
            dev.update(label=label, trusted=trusted)
            if changed:
                self.event(data, "Trust updated", dev,
                           "Marked recognized." if trusted else "Marked for review.", now())
            atomic_write(self.path, data)
            self.data = data

    def snapshot(self):
        with self.lock:
            devices = copy.deepcopy(list(self.data["devices"].values()))
            if self.status == "waiting" or self.last_scan is None:
                for dev in devices:
                    dev["observation"] = "not observed"
            devices.sort(key=lambda d: (d["observation"] == "not observed", d["trusted"],
                                        int(ip_address(d["ip"]))))
            return {"status": self.status, "message": self.message, "network": str(NETWORK),
                    "gateway": str(GATEWAY), "router_model": ROUTER_MODEL,
                    "pc": self.current_ip, "last_scan": self.last_scan, "scan_interval": SCAN_SECONDS,
                    "unmatched_replies": self.unmatched_replies,
                    "devices": devices, "events": copy.deepcopy(self.data["events"][-80:][::-1])}


def collector(inventory):
    while True:
        started = time.monotonic()
        inventory.mark_scanning()
        try:
            config, observations, missing = discover()
            inventory.apply_scan(config, observations, missing)
            print(f"{now()} | {len(observations)} observed or cached devices | "
                  f"{missing} replies without usable MAC", flush=True)
        except Exception as exc:
            if isinstance(exc, (RuntimeError, FileNotFoundError)):
                detail = str(exc)
            else:
                detail = "Discovery or inventory save failed; previous findings are retained."
            inventory.mark_error(detail)
            print(f"{now()} | {detail}", flush=True)
        time.sleep(max(1, SCAN_SECONDS - (time.monotonic() - started)))


HTML = r'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloud5hield | Home network</title>
<style>
:root{color-scheme:dark;--bg:#0b1018;--panel:#111a26;--line:#28374a;--muted:#9aacbf;--text:#e8eef5;--cyan:#63d9f3;--green:#38d4a1;--amber:#f2ba72;--red:#fa7b86}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,"Segoe UI",sans-serif}
header{background:#0e1520;border-bottom:1px solid var(--line)}.shell{max-width:1440px;margin:auto;padding:20px 32px}.head{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}.brand{display:flex;align-items:center;gap:12px}.mark{width:45px;height:45px;border-radius:12px;color:var(--cyan);background:#102836;border:1px solid #255166;display:grid;place-items:center;font-size:19px;font-weight:800;letter-spacing:-1px}.brand strong{font-size:20px;letter-spacing:-.5px;display:block}.muted,small{color:var(--muted)}.pill{padding:6px 12px;border:1px solid var(--line);border-radius:99px;color:var(--amber);font-size:12px}.pill.ok{color:var(--green)}.pill.error{color:var(--red)}
h1{font-size:27px;letter-spacing:-.7px;margin:0 0 4px}h2{font-size:17px;margin:0 0 3px}p{margin:0}.intro{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.notice{padding:13px 16px;background:#172333;border:1px solid #35475b;border-radius:9px;color:#c9dceb;margin-bottom:18px}.notice.error{border-color:#783b44;color:#ffd2d6}.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}.card strong{display:block;font-size:30px;letter-spacing:-1px;margin:4px 0;font-variant-numeric:tabular-nums}.card small{display:block;font-size:12px}.green{color:var(--green)}.amber{color:var(--amber)}.cyan{color:var(--cyan)}
.panel{margin-bottom:16px}.panelhead{display:flex;justify-content:space-between;gap:14px;align-items:center;flex-wrap:wrap;margin-bottom:14px}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;white-space:nowrap}th,td{text-align:left;padding:11px 10px;border-bottom:1px solid #263449;vertical-align:middle}th{color:var(--muted);font-size:12px;font-weight:600}td:first-child,th:first-child{padding-left:0}td:last-child,th:last-child{padding-right:0}tbody tr:last-child td{border-bottom:none}.device-label{width:min(100%,205px);min-width:125px;background:#0d1520;border:1px solid #31465b;border-radius:6px;padding:7px 9px;font:inherit;color:var(--text)}input:focus,button:focus-visible,select:focus{outline:2px solid var(--cyan);outline-offset:2px}button,select{background:#1a2c3e;border:1px solid #39566d;border-radius:7px;color:#d8eef8;padding:7px 10px;font:inherit;cursor:pointer}button:hover{background:#253f54}button[disabled]{opacity:.6;cursor:default}.trust{border:1px solid #385448;color:var(--green);background:#163126}.review{color:var(--amber);background:#352a20;border-color:#5e492f}.tag{display:inline-block;font-size:11px;padding:4px 8px;border-radius:99px;border:1px solid #344353}.tag.green{border-color:#284c41;background:#112a23}.tag.amber{border-color:#614a30;background:#30281e}.tag.muted{color:#a4b4c8}.meta{font-size:12px;color:var(--muted)}.tablefoot{margin-top:12px;font-size:12px;color:var(--muted)}.event{display:grid;grid-template-columns:160px 140px 1fr;gap:14px;padding:12px 0;border-bottom:1px solid #263449}.event:last-child{border-bottom:0}.event strong{font-size:13px}.empty{padding:20px 0;text-align:center;color:var(--muted)}.scope{display:grid;grid-template-columns:1fr 1fr;gap:14px}.scope>div{border:1px solid #293b4c;border-radius:10px;padding:14px}.scope strong{display:block;margin-bottom:5px;color:var(--cyan)}footer{text-align:center;color:var(--muted);font-size:12px;padding:8px 0 26px}
@media(max-width:850px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.shell{padding:18px}.event{grid-template-columns:1fr;gap:3px}.scope{grid-template-columns:1fr}}@media(max-width:400px){.card{padding:11px}.card strong{font-size:23px}}
</style></head><body>
<header><div class="shell head"><div class="brand"><div class="mark">C5</div><div><strong>Cloud5hield</strong><small>Home Network Intelligence</small></div></div><span id="status" class="pill">Starting discovery</span></div></header>
<main class="shell">
<div class="intro"><div><h1>Home network overview</h1><p class="muted" id="meta">Checking Ethernet configuration…</p></div><button id="reload" type="button">Reload view</button></div>
<div id="notice" class="notice" role="status">Waiting for the first local discovery scan.</div>
<section class="cards" aria-label="Home network metrics">
<div class="card"><small>Recently reachable</small><strong class="green" id="reachable">—</strong><small>Confirmed in latest scan</small></div>
<div class="card"><small>Known inventory</small><strong id="inventory">—</strong><small>All observed device identities</small></div>
<div class="card"><small>Recognized devices</small><strong class="cyan" id="trusted">—</strong><small>Marked as recognized</small></div>
<div class="card"><small>Needs review</small><strong class="amber" id="review">—</strong><small>New or unrecognized identities</small></div>
</section>
<section class="panel"><div class="panelhead"><div><h2>Device inventory</h2><p class="meta">Name devices and mark ones you recognize. This does not approve or block router access.</p></div><select id="filter" aria-label="Filter devices"><option value="all">All devices</option><option value="review">Needs review</option><option value="trusted">Recognized</option></select></div>
<div class="tablewrap"><table><thead><tr><th>Device name</th><th>IPv4 address</th><th>MAC address</th><th>Evidence</th><th>Last confirmed (local)</th><th>Trust</th><th>Action</th></tr></thead><tbody id="rows"></tbody></table></div>
<div id="tableEmpty" class="empty">No device inventory yet.</div><p class="tablefoot">Devices may sleep, ignore ping, use randomized MACs, or be isolated by the router. “Not observed” is not proof a device is offline. Cached entries may be old.</p><p id="editStatus" class="meta" role="status"></p></section>
<section class="panel"><div class="panelhead"><div><h2>Activity history</h2><p class="meta">New observations and changes, retained locally.</p></div></div><div id="events"></div></section>
<section class="panel"><div class="panelhead"><div><h2>Security visibility</h2><p class="meta">What this collector can and cannot observe.</p></div></div><div class="scope">
<div><strong>Local device discovery · Active</strong><p class="muted">One short IPv4 echo per address on 192.168.1.0/24 and a Windows Ethernet neighbor-cache check every two minutes. No external network is probed.</p></div>
<div><strong>Internet-edge threats · Not connected</strong><p class="muted">This collector has no Spectrum WAN/firewall logs. It cannot see inbound traffic blocked by the router, diagnose VPN use, or locate external sources. Keep Spectrum Security Shield enabled.</p></div>
</div></section>
<footer>Private localhost dashboard · No AWS calls · No automatic blocking · No external lookups</footer>
</main>
<script>
const $=id=>document.getElementById(id);
const el=(tag,cls,txt)=>{const a=document.createElement(tag);if(cls)a.className=cls;if(txt!==undefined)a.textContent=txt;return a};
const localDate=t=>t?new Date(t).toLocaleString():"—";
const confirmed=d=>["self","icmp reply","reachable neighbor"].includes(d.observation);
const names={"self":"This PC","icmp reply":"Ping reply","reachable neighbor":"Reachable (ARP)","cached neighbor":"Cached only","not observed":"Not observed"};
let state=null,loading=false,editing=false;
function td(child){const t=el("td");if(child instanceof Node)t.append(child);else t.textContent=child;return t}
async function save(d,label,trusted){
  $("editStatus").textContent="Saving…";
  try{
    const r=await fetch("/api/device",{method:"POST",headers:{"Content-Type":"application/json","X-Cloud5hield":"home"},body:JSON.stringify({mac:d.mac,label,trusted})});
    if(!r.ok)throw Error("Unable to save this device.");
    $("editStatus").textContent="Saved. Recognition is a local inventory label, not router permission.";
    editing=false;await load(true);
  }catch(e){$("editStatus").textContent=e.message}
}
function table(s){
  const f=$("filter").value;
  const ds=s.devices.filter(d=>f==="all"||(f==="trusted"?d.trusted:!d.trusted));
  $("rows").replaceChildren();$("tableEmpty").hidden=ds.length>0;
  ds.forEach(d=>{
    const tr=el("tr"),input=el("input","device-label");input.value=d.label||"";input.placeholder="Name this device";input.maxLength=64;input.setAttribute("aria-label","Name for "+d.mac);
    input.addEventListener("focus",()=>editing=true);input.addEventListener("input",()=>editing=true);
    const saveName=el("button","","Save");saveName.type="button";saveName.onclick=()=>save(d,input.value,d.trusted);
    const button=el("button",d.trusted?"trust":"review",d.trusted?"Mark for review":"Recognize");
    button.type="button";button.onclick=()=>save(d,input.value,!d.trusted);
    tr.append(td(input),td(d.ip),td(el("span","meta",d.mac)),td(el("span","tag "+(confirmed(d)?"green":d.observation==="cached neighbor"?"amber":"muted"),names[d.observation]||d.observation)),td(localDate(d.last_confirmed)),td(button),td(saveName));$("rows").append(tr);
  })
}
function render(s,force){
  state=s;const ds=s.devices;
  $("meta").textContent=s.network+" · Gateway "+s.gateway+" · "+s.router_model+(s.pc?" · PC "+s.pc:"")+" · Last scan "+localDate(s.last_scan);
  $("status").textContent={waiting:"Starting discovery",scanning:"Discovery running",ok:"Collector running",error:"Discovery paused"}[s.status]||s.status;
  $("status").className="pill "+(s.status==="ok"?"ok":s.status==="error"?"error":"");
  $("notice").className="notice "+(s.status==="error"?"error":"");
  $("notice").textContent=s.message+(s.status==="error"&&s.last_scan?" Showing prior scan, not current reachability.":"")+(s.unmatched_replies?" "+s.unmatched_replies+" ping replies could not be assigned a MAC identity.":"");
  $("reachable").textContent=s.last_scan?ds.filter(confirmed).length:"—";
  $("inventory").textContent=ds.length;
  $("trusted").textContent=ds.filter(d=>d.trusted).length;
  $("review").textContent=ds.filter(d=>!d.trusted).length;
  if(force||!editing)table(s);
  $("events").replaceChildren();if(!s.events.length)$("events").append(el("div","empty","No activity recorded yet."));
  for(const event of s.events){const item=el("div","event");item.append(el("span","meta",localDate(event.at)),el("strong",event.type==="New device"?"amber":"",event.type),el("span","",event.message));$("events").append(item)}
}
async function load(force=false){if(loading)return;loading=true;
  try{const r=await fetch("/api/home",{cache:"no-store"});if(!r.ok)throw Error("Home collector unavailable.");render(await r.json(),force)}
  catch(e){$("notice").className="notice error";$("notice").textContent=e.message}
  finally{loading=false}
}
$("reload").onclick=()=>{editing=false;load(true)};$("filter").onchange=()=>{editing=false;if(state)table(state)};
load();setInterval(load,5000);
</script></body></html>'''

DENIED = '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Access denied | Cloud5hield</title>\n<style>\n:root{color-scheme:dark;--bg:#0b1018;--panel:#111a26;--line:#263449;--text:#e8eef5;--muted:#98a9bd;--cyan:#63d9f3;--red:#fa7b86}\n*{box-sizing:border-box}\nbody{margin:0;min-height:100dvh;display:flex;flex-direction:column;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}\nheader{background:#0e1520;border-bottom:1px solid var(--line)}\n.shell{width:min(100%,1440px);margin:auto;padding:20px 32px}\n.brand{display:flex;align-items:center;gap:12px}\n.brand-mark{color:var(--cyan);font-size:19px;font-weight:800;letter-spacing:-1px;background:#102836;border:1px solid #255166;width:45px;height:45px;display:grid;place-items:center;border-radius:12px}\n.brand strong{display:block;font-size:20px;letter-spacing:-.6px}\n.brand small{color:var(--muted)}\nmain{flex:1;width:100%;display:grid;place-items:center;padding:48px 24px;position:relative;background:radial-gradient(ellipse at center,#132332 0%,#0b1018 67%)}\n.panel{position:relative;width:min(100%,580px);padding:46px 42px;text-align:center;background:linear-gradient(155deg,#14212e,#101923);border:1px solid #314358;border-radius:20px;box-shadow:0 24px 80px #050a1280}\n.lock{position:relative;display:grid;place-items:center;margin:0 auto 24px;width:80px;height:80px;border-radius:24px;background:#192d3c;border:1px solid #345568}\n.lock-body{width:33px;height:27px;border:2px solid var(--cyan);border-radius:6px;position:relative;top:8px}\n.lock-body:before{content:"";position:absolute;left:6px;right:6px;top:-20px;height:19px;border:2px solid var(--cyan);border-radius:12px 12px 0 0;border-bottom:0}\n.lock-body:after{content:"";position:absolute;width:4px;height:9px;border-radius:2px;background:var(--cyan);left:calc(50% - 2px);top:8px}\n.code{font-size:clamp(58px,13vw,100px);font-weight:780;line-height:1.03;letter-spacing:-.08em;color:var(--text);margin:12px 0}\nh1{margin:0;font-size:clamp(25px,5vw,34px);letter-spacing:-.035em}\np{max-width:390px;color:var(--muted);margin:14px auto 0}\n.status{display:inline-flex;align-items:center;gap:8px;color:#ffc4c9;background:#3a2029;border:1px solid #6d3543;padding:6px 13px;border-radius:999px;font-size:12px;font-weight:650;letter-spacing:.04em}\n.status:before{content:"";width:7px;height:7px;background:var(--red);border-radius:50%}\nfooter{border-top:1px solid var(--line);text-align:center;color:var(--muted);padding:18px 24px;font-size:12px}\n@media(max-width:480px){.shell{padding:16px 20px}.panel{padding:32px 24px}main{padding:32px 16px}}\n</style>\n</head>\n<body>\n<header><div class="shell"><div class="brand"><div class="brand-mark" aria-hidden="true">C5</div><div><strong>Cloud5hield</strong><small>Network Intelligence Center</small></div></div></div></header>\n<main><section class="panel" aria-labelledby="title">\n<div class="lock" aria-hidden="true"><span class="lock-body"></span></div>\n<div class="status">RESTRICTED ACCESS</div>\n<div class="code">403</div>\n<h1 id="title">Access denied</h1>\n<p>You do not have permission to access this server. This resource is restricted to authorized users.</p>\n</section></main>\n<footer>Cloud5hield &middot; Network Intelligence Center</footer>\n</body></html>'


class Handler(BaseHTTPRequestHandler):
    inventory = None

    def respond(self, code, content, content_type="text/html; charset=utf-8"):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def json_response(self, code, value):
        self.respond(code, json.dumps(value, ensure_ascii=False), "application/json; charset=utf-8")

    def valid_request(self):
        try:
            local = ip_address(self.client_address[0]).is_loopback
        except ValueError:
            local = False
        hosts = self.headers.get_all("Host") or []
        if not local or len(hosts) != 1 or hosts[0].lower() not in HOSTS:
            self.respond(403, DENIED)
            return False
        return True

    def do_GET(self):
        if not self.valid_request():
            return
        path = urlsplit(self.path).path
        if path in ("/", "/home"):
            self.respond(200, HTML)
        elif path == "/api/home":
            self.json_response(200, self.inventory.snapshot())
        elif path == "/access-denied":
            self.respond(403, DENIED)
        else:
            self.respond(404, "<!doctype html><title>Not found</title><h1>Page not found</h1>")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        if not self.valid_request():
            return
        if urlsplit(self.path).path != "/api/device":
            self.json_response(404, {"error":"Not found"})
            return
        origin = self.headers.get("Origin")
        if (origin != "http://" + self.headers["Host"] or
            self.headers.get("X-Cloud5hield") != "home" or
            self.headers.get("Content-Type") != "application/json"):
            self.json_response(403, {"error":"Invalid local update"})
            return
        try:
            n = int(self.headers.get("Content-Length","0"))
            if not 1 <= n <= 4096:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(n))
            self.inventory.update_device(body["mac"], body["label"], body["trusted"])
        except (ValueError, KeyError, TypeError, AttributeError):
            self.json_response(400, {"error":"Invalid device update"})
            return
        except OSError:
            self.json_response(503, {"error":"Inventory save failed"})
            return
        self.json_response(200, {"ok": True})

    def log_message(self, fmt, *args):
        # Suppress repetitive local dashboard polling logs.
        return


def main():
    inventory = Inventory()
    Handler.inventory = inventory
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 80), Handler)
    except OSError:
        print("Port 80 is unavailable. Stop the old Cloud5hield monitor first.")
        raise
    print("Cloud5hield Home: http://cloud5hield.com/", flush=True)
    print("Local discovery only. The first sweep may take up to a minute. Ctrl+C stops monitoring.", flush=True)
    threading.Thread(target=collector, args=(inventory,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nHome monitoring stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
