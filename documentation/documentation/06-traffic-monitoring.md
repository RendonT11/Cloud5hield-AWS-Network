# Network Traffic Monitoring

## Objective
Monitor real network traffic within the Cloud5hield
VPC and analyze accepted and rejected flow records.

## Services
- AWS VPC Flow Logs
- Amazon CloudWatch
- CloudWatch Logs Insights

## Configuration
- Filter: All traffic
- Aggregation interval: 1 minute
- Destination: CloudWatch Logs
- Log group: /cloud5hield/vpc-flow-logs

## Monitoring Dashboard
Created Cloud5hield-Network-Monitor with four widgets

1. Accepted vs Rejected Traffic
2. Most Targeted TCP Ports
3. Top Rejected Source IPs
4. Rejected Traffic Over Time

## Observed Results
During one monitoring interval the system recorded
608 accepted or rejected flow records

- Accepted: 493
- Rejected: 115

External SSH connectivity testing failed as expected.
Unsolicited external traffic was also recorded
and rejected by the network security controls.

## Results
Successfully implemented network monitoring
using actual traffic generated within and
directed toward the AWS infrastructure.
