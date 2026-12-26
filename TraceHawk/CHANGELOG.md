# Changelog

## TraceHawk update — Submission documentation

- Added the problem statement and a TH-009 limitation to the README, and a current-results summary to `RESULTS.md`.
- Added a short README at the repository root.
- Documentation only.

## TraceHawk update — Slow password spraying (TH-009)

- Added TH-009 (weight 15): failures against 4 or more accounts from one IP within 60 minutes, unless most accounts seen succeed. Fast sprays are left to TH-004.
- Added `slow_spray_min_accounts` and `slow_spray_window_minutes` to `config.json`.
- Added TH-009 to the expected rules of M10, HM06 and HM07. Labels and minimum severities are unchanged.
- M10, HM06 and HM07 are now raised; HM07 stays below its minimum severity. HB05 is a new, known false alarm.
- Original set F1: 0.79 to 0.83 (any incident); MEDIUM or higher is unchanged at 0.67. These are in-sample results.
- Added 7 tests.

Validation: 127 tests passed on Python 3.13.3 (Linux); the sample result is unchanged.

## TraceHawk update — Distributed password guessing (TH-010)

- Added TH-010 (weight 30): first observed success from an IP after failures on the account from 4 or more IPs within 15 minutes.
- Added `distributed_min_ips` and `distributed_window_minutes` to `config.json`.
- Added TH-010 to the expected rules of M09, HM04 and HM05. Labels and minimum severities are unchanged.
- M09 and HM04 are now raised. HB06 is a new, known false alarm.
- Original set F1: 0.74 to 0.79 (any incident), 0.60 to 0.67 (MEDIUM or higher). These are in-sample results.
- Added 7 tests.

Validation: 120 tests passed on Python 3.13.3 (Linux); the sample result is unchanged.

## TraceHawk update — Slow password guessing (TH-008)

- Added TH-008 (weight 30): first observed success from an IP after 5 or more failures on one account within 60 minutes. Fast bursts are left to TH-002.
- Added `slow_guess_threshold` and `slow_guess_window_minutes` to `config.json`.
- Added TH-008 to the expected rules of M08, HM01, HM02, HM03 and HM08. Labels and minimum severities are unchanged.
- M08 and HM01 are now raised. HB02 is a new, known false alarm.
- Original set F1: 0.69 to 0.74 (any incident), 0.53 to 0.60 (MEDIUM or higher). These are in-sample results.
- Added 8 tests.

Validation: 113 tests passed on Python 3.13.3 (Linux); the sample result is unchanged.

## TraceHawk update — Slow and distributed guessing baseline

- Added 17 labelled synthetic scenarios in `data/evaluation/slow_guessing.json`; the original 24 are unchanged.
- `evaluate.py` scores the new set separately.
- Recorded the baseline and labelling method in `data/evaluation/SLOW_GUESSING.md`.
- Added 1 test. Detection behaviour is unchanged.

Validation: 105 tests passed on Python 3.13.3 (Linux); the original evaluation scores are unchanged.

## TraceHawk update — README for presentation

- Reorganised the README: sample result, architecture diagram, code layout, design decisions, rule weights, Windows and Linux run steps, evaluation results and limits.
- Documentation only; no code, data or test changes.

Validation: 104 tests passed on Python 3.13.3 and 3.11 (Linux).

## TraceHawk update — Investigation workflow and report filtering

- Added stable incident keys based on source record content.
- Added analyst-controlled status with history (`case.py`); the pipeline never changes it.
- Changed incidents are flagged for review instead of inheriting an earlier status.
- Added incident summaries, affected entities and suggested next checks.
- Added search, severity and status filtering to the self-contained HTML report.

Validation: 104 tests passed on Python 3.13 (Linux); the sample result and evaluation scores are unchanged. Report filtering was checked in headless Chromium.

## TraceHawk update — Robustness

- Invalid log records are set aside in `rejected_records.json` instead of stopping the run.
- `config.json` is validated; unknown settings and unusable values are errors.
- CSV text that could run as a spreadsheet formula is prefixed with an apostrophe.
- `main.py` works from any folder.
- Each run writes `tracehawk.log`.
- Input files with a UTF-8 byte order mark are accepted.

Validation: 95 tests passed on Python 3.13 (Linux); the sample result and evaluation scores are unchanged.

## TraceHawk update — Explainable correlation

- IP links no longer join different sessions, and sessionless events chain for at most `max_ip_chain_minutes` (30).
- Shared sessions link events up to `session_window_minutes` (60) apart, including across an IP change, which is noted in the reason.
- Each group and incident records the links that formed it; the HTML report shows them.
- Added 11 labelled grouping scenarios, scored by `evaluate.py`.
- Known trade-off: slow activity longer than the chain cap is split.

Validation: 74 tests passed on Python 3.13 (Linux); the sample run is unchanged.

## TraceHawk update — Detection tuning

- Event names are matched case-insensitively; `raw_record` keeps the original value.
- Failure thresholds (TH-001, TH-002, TH-006) count near-simultaneous records from different sources once. Reconciliation is unchanged.
- Added TH-007, successful login after password spraying (weight 55).
- Raised the TH-002 weight from 20 to 50, so success after repeated failures is HIGH without later privileged activity.
- Overlap suppression now covers TH-002 and TH-007 evidence, so shared events are not scored twice.
- Added `duplicate_count_tolerance_seconds` and `spray_max_success_ratio` to `config.json`.
- Added TH-007 to the M06 expected rules. Before and after results are in `data/evaluation/RESULTS.md`.

Validation: 68 tests passed on Python 3.13 (Linux); the sample run is unchanged.

## TraceHawk update — Evaluation baseline

- Added 24 labelled synthetic scenarios (12 malicious, 12 benign) in `data/evaluation/scenarios.json`.
- Added `evaluate.py` and `tracehawk/evaluation/` to report precision, recall, F1, false-positive and false-negative rates per rule and per scenario.
- Recorded the pre-tuning results and methodology in `data/evaluation/BASELINE.md`.
- Added 5 tests for scoring, dataset validation and reproducibility. Detection behaviour is unchanged.

Validation: 55 tests passed on Python 3.13 (Linux); the sample run is unchanged.

## TraceHawk update — Incident integrity

- TH-001 and TH-004 now report each separate burst instead of only the first per source. A sustained burst raises one alert.
- Moved incident construction from `main.py` to `tracehawk/investigation/incidents.py`.
- Each alert now belongs to exactly one incident, and every alert evidence event appears in that incident's timeline.
- Alerts are combined when they share activity evidence or touch the same correlation group. A multi-account password spray is one incident.
- TH-005 baseline logins are kept as context. They do not merge incidents or change start and end times.
- Added `affected_users` and `context_event_ids` to incident reports and the HTML report. `username` is `multiple` when an incident spans accounts.
- Added 10 tests for burst detection and incident construction.

Validation: 50 tests passed on Python 3.13 (Linux); the sample run is unchanged (9 source records, 8 canonical events, 1 duplicate candidate, 5 alerts, 1 incident, HIGH 55).

## TraceHawk update — Event provenance and reconciliation

- Added source-local record IDs and preserved original input records during normalisation.
- Added conservative cross-source duplicate reconciliation with canonical-event selection.
- Corrected the main execution flow so detection, correlation, and incident construction run once against canonical events.
- Kept all annotated source records in CSV and JSON exports.
- Added provenance references to detection evidence and HTML timelines.
- Replaced the overlapping-rule-sensitive confidence indicator with an evidence-quality indicator based on reference coverage, source diversity, temporal context, and available identifiers.
- Added integration and reporting tests.

Validation performed in the project environment: 40 tests passed; sample run identified 9 source records, 8 canonical events, 1 duplicate candidate, 5 alerts, and 1 incident.
