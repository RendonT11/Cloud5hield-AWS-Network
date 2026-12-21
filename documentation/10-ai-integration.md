# AI Powered Security Analysis

## Objective

Integrate a local AI model to interpret network
traffic findings and provide security recommendations.

## Technologies

- Python
- Ollama
- Qwen3 8B
- Local REST API

## Implementation

- Collect network statistics from the Python analyzer.
- Send summarized findings to the local AI model.
- Generate human-readable security reports.
- Identify unusual network activity.
- Recommend areas that require further investigation.

## Security and Privacy

- AI processing runs locally.
- Raw source and destination IP addresses are excluded
  from live AI analysis prompts.
- No automatic changes are made to AWS resources.
- AI recommendations require human review.

## Limitations

AI generated reports may contain inaccurate
interpretations and must be verified against
the original network data.

## Outcome

Successfully integrated a local AI security analyst
into Cloud5hield to help interpret network activity
and support security investigations.
