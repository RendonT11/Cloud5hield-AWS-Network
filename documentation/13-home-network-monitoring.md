# Home Network Monitoring

## Objective

Expand Cloud5hield beyond AWS by developing a local
network monitoring system that discovers devices
connected to a home network.

## Technologies

1. Python
2. Windows PowerShell
3. ICMP
4. ARP neighbor cache
5. HTML, CSS, and JavaScript
6. JSON storage

## Features

1. Automatic device discovery every two minutes.
2. Identification of IP and MAC addresses.
3. Custom device names.
4. Recognized and unrecognized device classification.
5. Device activity history.
6. IP address change detection.

## Initial Test Results

| Metric | Result |
| --- | ---: |
| Discovered devices | 6 |
| Recognized devices | 1 |
| Devices requiring review | 5 |

## Security and Privacy

Network information is stored locally.
The dashboard is restricted to localhost access.
Monitoring is limited to the authorized home network.

## Limitations

Unrecognized devices are not necessarily malicious.
Devices may be missed due to sleep mode or network
restrictions. The system does not automatically block
devices or monitor external router firewall logs.

## Outcome

Successfully developed a home network monitoring
prototype that provides device visibility and
tracks changes within a local network.
