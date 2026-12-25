# Evaluation baseline (before detection tuning)

```text
Synthetic scenarios: 24

Per rule (did the rule fire in the scenario?)
                     TP   FP   FN   TN    Prec  Recall      F1     FPR
TH-001                4    2    1   17    0.67    0.80    0.73    0.10
TH-002                2    1    1   20    0.67    0.67    0.67    0.05
TH-003                5    0    0   19    1.00    1.00    1.00    0.00
TH-004                2    1    0   21    0.67    1.00    0.80    0.04
TH-005                1    1    0   22    0.50    1.00    0.67    0.04
TH-006                1    0    0   23    1.00    1.00    1.00    0.00

Per scenario (was a malicious scenario raised?)
                     TP   FP   FN   TN    Prec  Recall      F1     FPR
any_incident          8    6    4    6    0.57    0.67    0.61    0.50
medium_or_higher      4    2    8   10    0.67    0.33    0.44    0.17

Disagreements with labels
  M03 Brute force that succeeds, no later activity seen: severity MEDIUM, needs HIGH
  M06 Password spray followed by a successful login: severity MEDIUM, needs HIGH
  M07 Login from a new source, then privilege escalation: severity LOW, needs MEDIUM
  M08 Slow brute force below the rate threshold, then success: severity none, needs MEDIUM
  M09 Failures from five addresses against one account, then success: severity none, needs MEDIUM
  M10 Slow password spray below the rate threshold: severity none, needs LOW
  M11 Stolen password used first time, then sensitive file access: severity LOW, needs MEDIUM
  M12 Brute force and success logged with capitalised event names: missed TH-001, TH-002; severity none, needs HIGH
  B05 Three users behind one NAT address mistype, then succeed: unexpected TH-004; benign incident (MEDIUM)
  B06 User forgets a new password: three failures, then success: unexpected TH-001, TH-002; benign incident (MEDIUM)
  B07 Known user logs in from a new network: unexpected TH-005; benign incident (LOW)
  B08 Routine file access by an administrator: benign incident (LOW)
  B09 Two failures reported by two sources, one second apart: unexpected TH-001; benign incident (LOW)
  B11 Scheduled job reads its configuration: benign incident (LOW)
```

## Methodology

- 24 synthetic scenarios (12 malicious, 12 benign) in `scenarios.json`, each run in isolation through the full pipeline with `config.json`.
- `expected_rules` are analyst judgements. TH-003 is a contextual signal, so it is expected whenever sensitive activity occurs. Other rules are expected only when the pattern is actually suspicious.
- Per rule, a scenario counts once: the rule fired or it did not.
- Per scenario, "positive" means malicious. It is scored for any incident and for MEDIUM or higher.
- `min_severity` is a judgement about how urgently a malicious scenario should be reviewed.
- Detection latency is not measured because the pipeline processes logs in batch.
- Correlation grouping is not scored yet.

## Limits

The scenarios and labels were written with knowledge of the rules and their known weaknesses. The set is small and not representative of real traffic, so these figures are a regression baseline, not an estimate of real-world accuracy. Changing a label to improve a score defeats the purpose; record the reason for any label change.
