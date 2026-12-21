# Machine Learning Anomaly Detection

## Objective

Implement machine learning to identify unusual
patterns in AWS network traffic.

## Technology

- Python
- Scikit-learn
- Isolation Forest

## Implementation

Network flow records are grouped into time windows
and analyzed using traffic characteristics:

- Accepted traffic records.
- Rejected traffic records.
- Traffic rejection rate.
- Unique rejected destination ports.
- Unique rejected traffic sources.

The Isolation Forest model identifies unusual
traffic patterns that may require investigation.

## Test Results

The model identified five anomalous time windows
during the initial historical traffic analysis.

## Limitations

An anomaly does not automatically indicate an attack.
Unusual activity requires further investigation
to determine its cause.

## Outcome

Successfully integrated experimental machine
learning anomaly detection into Cloud5hield.
