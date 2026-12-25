# TraceHawk

**Security Event Correlation & Investigation Engine**

TraceHawk is a Python-based security investigation tool designed to analyse security events from multiple log sources, identify suspicious activity patterns, correlate related events, and generate explainable investigation reports.

## Problem Statement

Security monitoring environments generate events from different systems and applications. Investigating these events individually can make it difficult to understand relationships between activities and prioritise suspicious behaviour.

TraceHawk addresses this problem through event normalisation, rule-based detection, event correlation and structured incident reporting.

## Key Features

- Multi-source JSON log ingestion
- Common event schema and timestamp normalisation
- Repeated authentication failure detection
- Successful authentication after repeated failures detection
- Sensitive and privileged activity monitoring
- Graph-based event correlation
- Explainable severity scoring
- JSON, CSV and HTML reporting
- Automated unit tests

## Architecture

Raw Logs → Ingestion → Normalisation → Detection → Correlation → Severity Assessment → Investigation Reports

## Technology Stack

- Python
- JSON and CSV
- Pytest
- Git

## Running the Project

```bash
pip install -r requirements.txt
python main.py
```

## Security Trade-offs

The detection engine uses configurable rules and thresholds. Lower thresholds may increase detection sensitivity but can also increase false positives. Higher thresholds can reduce alert noise while potentially missing lower-volume suspicious activity.

Correlation uses user, source IP, session and timestamp relationships. These identifiers are useful for investigation but are not independently sufficient to establish malicious intent.

## Evaluation

The system is evaluated using synthetic authentication and system events, with tests covering expected detection behaviour, unrelated activity, missing information and correlation scenarios.

## Limitations

- Current ingestion supports structured JSON logs.
- Detection rules are heuristic and require tuning.
- The prototype does not perform automated containment or remediation.
- Synthetic evaluation does not establish production detection effectiveness.
- Correlation requires further optimisation for high-volume environments.

## Future Improvements

- Windows Event Log and Linux authentication log adapters.
- Streaming event ingestion.
- More advanced correlation rules.
- Detection-rule configuration and versioning.
- Improved false-positive analysis.
- Persistent event storage and investigation history.

## Scope and Safety

TraceHawk is an educational defensive security project. Its sample events are synthetic and its detections are intended to support investigation, not automatically establish that an account or system has been compromised.