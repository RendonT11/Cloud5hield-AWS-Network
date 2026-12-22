# Cloud5hield Network Intelligence

## Overview

This component provides AWS traffic analysis, machine
learning anomaly detection, AI security reports, and
local network device monitoring.

## Requirements

1. Python
2. AWS CLI
3. Ollama with Qwen3 8B
4. Windows PowerShell for home network monitoring

## Installation

From the ai directory, run:

    python -m pip install -r requirements.txt

## Python Scripts

| File | Purpose |
| --- | --- |
| analyzer.py | AWS traffic analysis |
| detector.py | Network probing detection |
| ml_detector.py | Machine learning anomaly detection |
| dashboard.py | Historical analysis dashboard |
| live_monitor.py | Live AWS monitoring dashboard |
| home_monitor.py | Local network device discovery |
| test_detector.py | Automated detection testing |

## Running the Application

Generate a traffic analysis:

    python analyzer.py

Launch live AWS monitoring:

    python live_monitor.py

Launch home network monitoring:

    python home_monitor.py

The live dashboards are accessible at http://127.0.0.1.
Run only one live monitoring dashboard at a time.

## Configuration

AWS monitoring requires an authorized AWS CLI profile
named cloud5hield-reader and access to the configured
CloudWatch log group.

Home monitoring requires the correct Ethernet adapter,
local subnet, and gateway configuration.

## Testing

    python test_detector.py

## Privacy

Private network reports and credentials must never
be committed to GitHub.