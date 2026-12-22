from collections import defaultdict
from ipaddress import ip_address, ip_network
from datetime import datetime, timezone
import json

VPC = ip_network("10.0.0.0/16")


def detect_port_probing(events):
    groups = defaultdict(list)

    for event in events:
        fields = event["message"].split()

        if len(fields) != 14:
            continue

        if fields[7] != "6" or fields[12:14] != ["REJECT", "OK"]:
            continue

        try:
            source = ip_address(fields[3])
            destination = ip_address(fields[4])
            port = int(fields[6])
            window = int(fields[10]) // 300 * 300
        except ValueError:
            continue

        if source not in VPC and destination in VPC:
            groups[(source, destination, window)].append(port)

    incidents = []

    for (source, destination, window), ports in groups.items():
        unique_ports = sorted(set(ports))

        if len(unique_ports) >= 8 and len(ports) >= 10:
            incidents.append({
                "type": "Possible TCP port probing",
                "source": str(source),
                "destination": str(destination),
                "window_utc": datetime.fromtimestamp(
                    window, timezone.utc
                ).isoformat(),
                "rejected_records": len(ports),
                "unique_ports": unique_ports
            })

    incidents.sort(
        key=lambda incident: len(incident["unique_ports"]),
        reverse=True
    )

    # Keep actual IP addresses in a local file.
    with open("incidents.local.json", "w") as file:
        json.dump(incidents, file, indent=2)

    # Return findings without IP addresses.
    return [
        {
            key: value for key, value in incident.items()
            if key not in ("source", "destination")
        }
        for incident in incidents
    ]