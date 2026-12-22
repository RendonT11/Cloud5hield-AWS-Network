import subprocess
import json
import urllib.request
import time
from collections import Counter
from detector import detect_port_probing
from ml_detector import detect_anomalies

# Retrieve AWS network logs
start_time = int((time.time() - 48 * 3600) * 1000)

command = [
    "aws", "logs", "filter-log-events",
    "--log-group-name", "/cloud5hield/vpc-flow-logs",
    "--profile", "cloud5hield-reader",
    "--start-time", str(start_time),
    "--max-items", "10000",
    "--output", "json",
    "--no-cli-pager"
]

print("Retrieving Cloud5hield network logs...")

result = subprocess.run(
    command, capture_output=True,
    text=True, encoding="utf-8"
)

if result.returncode != 0:
    raise SystemExit(result.stderr)

data = json.loads(result.stdout)
events = data["events"]

# Analyze network records
accepted = 0
rejected = 0
skipped = 0
ports = Counter()

for event in events:
    fields = event["message"].split()

    if len(fields) != 14 or fields[0] != "2" or fields[13] != "OK":
        skipped += 1
        continue

    if fields[12] == "ACCEPT":
        accepted += 1

    elif fields[12] == "REJECT":
        rejected += 1

        if fields[7] == "6":
            ports[fields[6]] += 1

summary = {
    "records_retrieved": len(events),
    "accepted": accepted,
    "rejected": rejected,
    "skipped": skipped,
    "top_rejected_tcp_ports": ports.most_common(5),
    "sample_limited": bool(data.get("NextToken"))
}

summary["possible_port_probing"] = detect_port_probing(events)
summary["machine_learning"] = detect_anomalies(events)
print("\nNETWORK SUMMARY")
print(json.dumps(summary, indent=2))

if accepted + rejected == 0:
    raise SystemExit("No usable flow records found.")

# Send the summary to local AI
prompt = f"""
You are the security analyst for Cloud5hield.

KNOWN NETWORK ARCHITECTURE:
- AWS VPC: 10.0.0.0/16
- Public subnet: 10.0.1.0/24
- Private subnet: 10.0.2.0/24
- Public web server runs NGINX on HTTP port 80.
- HTTP access is restricted to a trusted IP address.
- Private Python application uses TCP port 8080.
- Only the web server security group can access it.
- Inbound SSH is blocked.
- Server administration uses AWS Systems Manager.
- HTTPS and MongoDB are not deployed.

OBSERVED NETWORK DATA:
{json.dumps(summary, indent=2)}

Generate a security report containing:
1. Network activity summary
2. Evidence-based security findings
3. Prioritized investigation recommendations
4. Data limitations

RULES:
- Refer to flow records, not individual connections.
- Rejected traffic alone does not prove an attack.
- Do not assume services exist based on port numbers.
- Do not assume firewall rules are misconfigured.
- If no probing patterns match, state that clearly.
- Do not invent evidence.
- Acknowledge incomplete or limited samples.
- Keep the report under 250 words.
"""

print("\nGenerating AI security analysis...")

payload = json.dumps({
    "model": "qwen3:8b",
    "prompt": prompt,
    "stream": False,
    "think": False
}).encode("utf-8")

request = urllib.request.Request(
    "http://127.0.0.1:11434/api/generate",
    data=payload,
    headers={"Content-Type": "application/json"}
)

with urllib.request.urlopen(request, timeout=180) as response:
    analysis = json.load(response)

print("\nCLOUD5HIELD AI SECURITY REPORT\n")
print(analysis["response"])
# Save results for the dashboard
report = {
    "generated_at_utc": time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
    ),
    "mode": "Historical analysis",
    "summary": summary,
    "ai_report": analysis["response"]
}

with open("report.local.json", "w", encoding="utf-8") as file:
    json.dump(report, file, indent=2)

print("\nDashboard report saved successfully.")