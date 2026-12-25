# TraceHawk

**Security Event Correlation & Investigation Engine**

TraceHawk is a Python-based defensive security investigation prototype. It ingests structured logs from multiple sources, normalises them into a common event schema, identifies suspicious patterns, correlates related activity, reconciles likely duplicate observations, and produces explainable investigation reports.

## Problem Statement

Security monitoring environments generate events from different systems and applications. Investigating those events individually can make it difficult to understand relationships between activities, distinguish duplicate observations from separate actions, and prioritise suspicious behaviour.

TraceHawk addresses this workflow through multi-source ingestion, event normalisation, provenance tracking, conservative cross-source reconciliation, rule-based detection, graph-based correlation, severity assessment, and structured reporting.

## Key Features

- Multi-source JSON log ingestion with input validation
- Common event schema and timezone-aware UTC timestamp normalisation
- Source-local event and source-record identifiers
- Preservation of original source records for auditability
- Conservative cross-source duplicate candidate reconciliation
- Brute-force authentication detection (TH-001)
- Successful authentication after repeated failures (TH-002)
- Sensitive and privileged activity monitoring (TH-003)
- Possible password spraying detection (TH-004)
- Unusual successful login source detection against observed history (TH-005)
- Privileged activity following suspicious authentication (TH-006)
- Graph-based event correlation
- Alert-to-incident association and duplicate-alert suppression
- Explainable severity scoring with overlapping evidence controls
- Separate evidence-quality indicator that does not increase merely because overlapping rules fire
- JSON, CSV, and HTML investigation reports with source provenance
- Automated tests for ingestion, normalisation, detection, correlation, reconciliation, severity, reporting, and the sample pipeline

## Architecture

```text
Raw JSON Logs
    |
    v
Ingestion and Validation
    |
    v
Normalisation + Source Provenance
    |
    v
Cross-source Duplicate Reconciliation
    |                         \
    |                          +--> Full source-level audit output
    v
Canonical Events
    |
    +--> Detection Rules
    |
    +--> Event Correlation
              |
              v
       Incident Construction
              |
              v
       Severity + Evidence Quality
              |
              v
       JSON / CSV / HTML Reports
```

Each alert belongs to exactly one incident, and all of its evidence appears in that incident's timeline. Alerts are combined when they share activity evidence or touch the same correlation group, so one incident can cover several accounts. TH-001 and TH-004 raise one alert per burst of activity.

Detection and correlation operate on canonical events. The full annotated source-event collection is retained in the normalised event exports, including records marked as duplicate observations.

## Detection Rules

| Rule | Purpose |
|---|---|
| TH-001 | Repeated failed logins against one account from one source IP |
| TH-002 | Successful login after repeated failures for the same account and source IP |
| TH-003 | Sensitive or privileged activity as an investigation signal |
| TH-004 | Failed authentication against multiple accounts from one source IP |
| TH-005 | Successful login from a source IP not previously observed for that user in the available successful-login history |
| TH-006 | Privileged activity following suspicious authentication in a matching user/session or fallback IP context |
| TH-007 | Successful login from an IP address that is password spraying, unless most accounts seen from it succeed |

Event names are matched case-insensitively. For failure thresholds, matching records from different sources within `duplicate_count_tolerance_seconds` count as one attempt; all records stay in the evidence.

TH-007 does not alert when more than `spray_max_success_ratio` of the accounts succeed. This reduces shared-gateway false alarms, but an attacker who also logs in to enough accounts they control could use it to evade the rule.

These rules are heuristic signals. They do not independently prove malicious intent or account compromise.

## Duplicate Reconciliation

Reconciliation is conservative and only considers records from different sources. Candidate records must agree on timestamp, event type, username, and metadata, and must share a session ID or source IP. Conflicting session IDs or IP addresses prevent a match.

The original records are retained with their source references. A canonical representative is used for detection and correlation to reduce duplicate alerting and timeline inflation. A match is a heuristic, not proof that two log records describe the same real-world action.

## Technology Stack

- Python 3.11+
- JSON and CSV
- Pytest
- Git

## Running the Project

From the `TraceHawk` project directory:

```bash
python -m pip install -r requirements.txt
python -m pytest -v
python main.py
```

Generated files are written to the directory configured by `reporting.output_directory` in `config.json` (default: `data/output`). Outputs include:

- `normalised_events.csv` — all source records with provenance and reconciliation annotations
- `normalised_events.json` — full normalised source records, including preserved raw records
- `alerts.json` — detection alerts and supporting evidence
- `investigation_report.json` — structured incident reports
- `investigation_report.html` — readable investigation report with alert evidence and source provenance

## Input Errors and Logs

- Invalid records are skipped and listed with reasons in `rejected_records.json`; the console and HTML report show when this happens. A missing file or unreadable JSON stops the run.
- Unknown or invalid settings in `config.json` stop the run with a message.
- In the CSV export, text starting like a spreadsheet formula is prefixed with `'`. JSON exports keep original values.
- Each run writes `tracehawk.log` to the output directory, replacing the previous one. A configuration error is shown on the console only. After a failed run, reports from the earlier run remain in the output directory.

## Investigating Incidents

Each incident has a key (`IK-...`) derived from the content of its source records, a summary, affected accounts, addresses and sessions, and suggested next checks. The HTML report can be searched and filtered by severity and status.

```bash
python case.py list
python case.py set IK-<key> INVESTIGATING --note "Contacting the owner"
python main.py
```

Statuses are `NEW`, `INVESTIGATING`, `CONTAINED` and `RESOLVED`. Only `case.py` changes them, and the last two need a note. They record what an analyst says was done; TraceHawk performs no containment. History is saved in `data/case_status.json` (not committed to Git; back it up if it matters). If an incident's evidence changes, its key changes and it is flagged for review without inheriting the old status.

## Evaluation

```bash
python evaluate.py
```

Scores the pipeline against labelled synthetic scenarios and writes `data/output/evaluation_report.json`. See `data/evaluation/BASELINE.md` for methodology and limits. These results do not measure real-world accuracy.

## Configuration

`config.json` controls failed-login thresholds, password-spraying account thresholds, post-authentication activity windows, correlation windows, and the report output directory.

## Severity and Evidence Quality

Severity is a rule-weighted prioritisation score, not a calibrated probability of compromise. The score caps at 100. A rule is not scored when its complete event evidence is already represented by a broader rule (TH-002, TH-006 or TH-007). A successful login after repeated failures scores HIGH, which also applies to a legitimate user who forgot a password.

Evidence quality measures reference coverage, provenance diversity, temporal evidence, and available session/network context. It is not a probability or statistical confidence estimate.

## Security Trade-offs and Limitations

- Current ingestion supports structured JSON logs only.
- Detection rules and severity weights are heuristic and require tuning against labelled datasets.
- An unfamiliar source IP is only identified relative to successful-login history present in the input; this is not a complete user baseline.
- Duplicate reconciliation is heuristic. It may miss duplicates or identify false duplicate candidates when independent events share the same attributes.
- Events are linked only for the same username: by shared session (up to `session_window_minutes`, even if the IP changes) or by shared IP (up to `time_window_minutes`, never joining two sessions, with sessionless chains capped at `max_ip_chain_minutes`). Slow activity longer than that cap is split across groups. Reports list the links that formed each group.
- Correlation uses user, source IP, session, and timestamp relationships. These identifiers are useful context but are not independently sufficient to establish malicious intent.
- The prototype does not perform automated containment or remediation.
- Synthetic evaluation does not establish production detection effectiveness.
- Correlation and reconciliation require further optimisation for high-volume environments.

## Scope and Safety

TraceHawk is an educational defensive security project. Its sample events are synthetic, and its detections are intended to support human investigation rather than automatically establish that an account or system has been compromised.
