# Python Traffic Analyzer

## Objective

Develop a Python-based traffic analyzer that retrieves
and analyzes AWS VPC Flow Logs to improve network
security visibility.

## Implementation

- Retrieve network logs from AWS CloudWatch.
- Parse and categorize network flow records.
- Identify accepted and rejected traffic.
- Detect frequently rejected destination ports.
- Generate local analysis reports.

## Sample Test Results

| Metric | Result |
| --- | ---: |
| Retrieved records | 10,000 |
| Accepted records | 6,626 |
| Rejected records | 1,780 |
| Skipped records | 1,594 |

## Security Considerations

- Uses read-only AWS log collection.
- Stores analysis reports locally.
- Does not automatically modify AWS resources.
- Excludes private network reports from GitHub.

## Limitations

Rejected traffic does not necessarily indicate a
cyberattack. Flow logs provide network metadata,
not packet contents.

## Outcome

Successfully developed a Python analyzer that
provides visibility into AWS network traffic and
establishes a foundation for automated threat detection.
