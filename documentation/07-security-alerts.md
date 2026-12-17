# Phase 7 - Automated Security Alerts

## Objective
Implement an automated notification system that
alerts administrators when rejected network traffic
reaches a configured threshold.

## AWS Services Used
- Amazon CloudWatch
- Amazon SNS
- VPC Flow Logs
- AWS IAM

## Alarm Configuration

| Setting | Configuration |
|---|---|
| Alarm Name | Cloud5hield-High-Rejected-Traffic |
| Log Group | /cloud5hield/vpc-flow-logs |
| Aggregation | COUNT(*) |
| Threshold | 50 rejected flow records |
| Evaluation Frequency | 5 minutes |
| Monitoring Window | 5 minutes |
| SNS Topic | Cloud5hield-Security-Alerts |
| Notification Type | Email |

## Testing and Results
- Successfully confirmed the SNS email subscription.
- Successfully delivered a manual SNS test message.
- Observed an automatic CloudWatch alarm transition
  caused by rejected network traffic.
- Verified CloudWatch successfully executed
  the SNS notification action.
- Confirmed email delivery through a controlled
  CloudWatch alarm state test.

## Security Considerations
The threshold is intended for demonstration purposes.
Rejected traffic does not necessarily indicate an
attack. Production thresholds should be adjusted
based on normal network traffic patterns.

## Outcome
Cloud5hield can monitor rejected network traffic
and automatically notify administrators when
the configured threshold is reached.
