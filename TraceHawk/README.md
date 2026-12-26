# TraceHawk

**Security log correlation and investigation engine**

TraceHawk reads authentication and system logs, detects suspicious patterns, groups related activity into incidents, and produces reports that show why each incident was raised and which source records support it.

It is an educational, defensive prototype: Python standard library for the core, pytest for tests, synthetic data throughout. It supports human investigation and does not prove that an account or system is compromised.

## Sample result

The included sample logs produce:

| Stage | Result |
|---|---|
| Source records | 9 |
| Canonical events after duplicate reconciliation | 8 (1 duplicate candidate) |
| Alerts | 5 (TH-001, TH-002, TH-003 twice, TH-006) |
| Incidents | 1: `alice`, HIGH, score 55 |

The incident is three failed logins, a successful login, then privileged activity. The score comes from TH-006 alone, because the other alerts describe events TH-006 already covers.

## Architecture

```mermaid
flowchart TD
    A["Raw JSON logs"] --> B["Ingestion and validation"]
    B -- invalid records --> R["rejected_records.json"]
    B --> C["Normalisation with source provenance"]
    C --> D["Cross-source duplicate reconciliation"]
    D -- all source records --> X["CSV and JSON audit exports"]
    D -- canonical events --> E["Detection rules"]
    D -- canonical events --> F["Event correlation"]
    E -- alerts --> G["Incident construction"]
    F -- groups and link reasons --> G
    G --> H["Severity and evidence quality"]
    H --> I["Summary, incident key, analyst status"]
    I --> J["JSON and HTML investigation reports"]
```

| Path | Responsibility |
|---|---|
| `main.py` | Runs the pipeline |
| `case.py` | Lists incidents and records analyst status |
| `evaluate.py` | Scores the pipeline against labelled scenarios |
| `config.py`, `config.json` | Validated settings |
| `tracehawk/ingestion`, `normalization` | Loading, common schema, reconciliation |
| `tracehawk/detection`, `correlation` | Rules and event grouping |
| `tracehawk/investigation` | Incidents, severity, summaries, cases |
| `tracehawk/reporting`, `evaluation` | Exports, HTML report, metrics |
| `data/raw`, `data/evaluation` | Sample logs, labelled scenarios, results |

### Design decisions

- **Provenance first.** Original records are kept and referenced by alerts. Duplicates are annotated, never deleted.
- **Conservative reconciliation.** Only records from different sources can match. They must agree on timestamp, event type, username and metadata, and share a session ID or source IP, with no conflict in either. A match is still a heuristic.
- **Explainable correlation.** Events are linked only for the same username: by shared session (up to `session_window_minutes`, even if the IP changes) or shared IP (up to `time_window_minutes`, never joining two sessions, with sessionless chains capped at `max_ip_chain_minutes`). Reports list the links that formed each group.
- **One home per alert.** Each alert belongs to exactly one incident, and all its evidence appears in that incident's timeline. One incident can cover several accounts.
- **No double counting.** A rule is not scored when a broader rule already covers all of its evidence.

## Detection rules

| Rule | Detects | Score weight |
|---|---|---|
| TH-001 | Repeated failed logins against one account from one IP | 15 |
| TH-002 | Successful login after repeated failures (same account and IP) | 50 |
| TH-003 | Sensitive or privileged activity, as context | 10 |
| TH-004 | Failures against several accounts from one IP (password spraying) | 25 |
| TH-005 | Successful login from an IP not seen before for that user | 10 |
| TH-006 | Privileged activity after suspicious authentication | 55 |
| TH-007 | Successful login from an IP that is spraying | 55 |
| TH-008 | First observed success from an IP after slow guessing on the account | 30 |
| TH-010 | First observed success from an IP after failures from several IPs on the account | 30 |

Severity adds the weights of the rules in an incident (each once, capped at 100): LOW below 25, MEDIUM from 25, HIGH from 50, CRITICAL from 75. It is a priority score, **not a probability of compromise**.

TH-008 needs at least `slow_guess_threshold` (5) failures for one account from one IP within `slow_guess_window_minutes` (60), then the first success from that IP in the input. It stays quiet for fast bursts, which TH-002 covers. It can raise a false alarm when a device retries an old password and is then updated, and it misses an attacker using an address the account has logged in from. If privileged activity follows and TH-006 also fires, both are scored, because TH-008 includes earlier failures.

TH-010 needs failures for one account from at least `distributed_min_ips` (4) addresses within `distributed_window_minutes` (15) before the success. It can raise a false alarm for a mobile user whose address changes while mistyping, which may be common on some networks. It misses attempts spread over longer periods, and success from an address the account has used before. TH-009 is reserved for slow spraying, which is not built yet.

Event names are matched case-insensitively. For failure thresholds, matching records from different sources within `duplicate_count_tolerance_seconds` count as one attempt. TH-007 stays quiet when more than `spray_max_success_ratio` of the accounts succeed, to reduce shared-gateway false alarms; an attacker who also logs in to enough accounts they control could use this to evade it.

## Running it

Requires Python 3.11 or later. Run these from the `TraceHawk` folder.

Windows (PowerShell):

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe main.py
.venv\Scripts\python.exe evaluate.py
```

Linux or macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest
.venv/bin/python main.py
.venv/bin/python evaluate.py
```

`main.py` reads `data/raw/auth_logs.json` and `data/raw/system_logs.json`, and writes to `data/output` (set by `reporting.output_directory`):

| File | Contents |
|---|---|
| `investigation_report.html` | Readable report with search, severity and status filters |
| `investigation_report.json` | Structured incident reports |
| `alerts.json` | Alerts and supporting evidence |
| `normalised_events.csv`, `.json` | All source records with provenance; JSON includes raw records |
| `rejected_records.json` | Invalid records and why they were skipped |
| `tracehawk.log` | Log of the latest run |

A missing file, unreadable JSON, or unknown or invalid setting stops the run. Reports from an earlier run remain after a failure. In the CSV, text that could run as a spreadsheet formula is prefixed with `'`.

### Investigating incidents

Each incident has a key (`IK-...`) derived from its source records, a summary, affected accounts, addresses and sessions, and suggested next checks. After running `main.py`, with the virtual environment's Python:

```powershell
.venv\Scripts\python.exe case.py list
.venv\Scripts\python.exe case.py set IK-<key> INVESTIGATING --note "Contacting the owner"
.venv\Scripts\python.exe main.py
```

Statuses are `NEW`, `INVESTIGATING`, `CONTAINED` and `RESOLVED`; the last two need a note. They record what an analyst says was done, as TraceHawk performs no containment. History is saved in `data/case_status.json`, which Git ignores. If an incident's evidence changes, its key changes and it is flagged for review without inheriting the old status.

## Evaluation

`python evaluate.py` runs 24 labelled synthetic scenarios (12 malicious, 12 benign), each in isolation.

| Was the malicious scenario raised? | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Any incident | 0.69 (11 of 16) | 0.92 (11 of 12) | 0.79 | 0.42 (5 of 12) |
| MEDIUM or higher | 0.78 (7 of 9) | 0.58 (7 of 12) | 0.67 | 0.17 (2 of 12) |

Correlation grouping, on 11 separate scenarios scored per pair of events: precision 1.00, recall 0.75, F1 0.86.

### What goes wrong

| Problem | Scenarios |
|---|---|
| Missed: slow password spraying | M10 |
| Raised, but ranked too low: new source then privilege use; stolen password then sensitive file access | M07, M11 |
| Benign activity raises an incident: shared NAT address, forgotten password (rated HIGH), new network, routine admin or scheduled-job file access | B05, B06, B07, B08, B11 |
| Slow activity split by the 30-minute correlation cap | G07 |

A separate set of 17 scenarios (8 malicious, 9 benign) targets slow and distributed guessing. Currently 2 of the 8 attacks are raised, and 2 of the 9 benign cases raise a false alarm (HB02, HB06). See [`SLOW_GUESSING.md`](data/evaluation/SLOW_GUESSING.md).

### How far to trust these numbers

- The data is synthetic and was written knowing the rules. These are regression figures, not estimates of real-world accuracy.
- Tuning was designed against the same scenarios, so the improvement over the baseline does not show how detection would do on unseen data.
- The set is small: one scenario moves a rate by several points.
- Detection latency and performance at volume are not measured.

Per-rule figures are printed by `evaluate.py`. See [`BASELINE.md`](data/evaluation/BASELINE.md) for methodology and [`RESULTS.md`](data/evaluation/RESULTS.md) for before and after tuning.

## Configuration

`config.json` sets failed-login, spraying, slow-guessing and distributed-guessing thresholds, post-authentication and correlation windows, and the output folder. Omitted settings use defaults.

## Limitations

- Input is structured JSON from two fixed files.
- Rules and weights are hand-chosen heuristics.
- Slow spraying below the rate threshold is not detected. Slow and distributed guessing on one account are detected only within the TH-008 and TH-010 limits, and only if they succeed.
- There are no process-execution rules, dashboard charts or correlation graph view.
- "Unseen IP" means unseen in the successful logins present in the input, not a full user baseline.
- Evidence quality measures reference coverage, source diversity, timing and available identifiers. Coverage is nearly always 100%, so it currently does little to tell incidents apart. It is not a confidence estimate.
- Reconciliation may miss duplicates, or match independent events that look alike.
- Correlation and reconciliation would need optimisation for high-volume use.
- No automated containment or remediation.
