# Live Network Monitoring Dashboard

## Objective

Develop a web based dashboard that provides near real time
visibility into AWS network activity and security findings.

## Technologies

- Python
- Flask
- HTML, CSS, and JavaScript
- AWS CloudWatch
- Ollama

## Dashboard Features

- Accepted and rejected traffic statistics.
- Traffic distribution charts.
- Most frequently rejected TCP destination ports.
- Machine learning anomaly detection results.
- Rule based security findings.
- AI generated security reports.

## Monitoring Configuration

- AWS log collection every 60 seconds.
- Dashboard refresh every 10 seconds.
- Rolling 20 minute analysis window.
- Five minute delay to account for log delivery.

## Security

The dashboard runs locally and performs read-only
AWS log collection. It does not automatically
modify network resources or security policies.

## Limitations

Monitoring is near real time due to AWS log delivery
delays. The dashboard must be running to collect data.

## Outcome

Successfully developed an interactive network
monitoring dashboard that combines cloud monitoring,
machine learning, and AI powered security analysis.
