# Evaluation results

## Current

Original 24 scenarios. Later sections record each stage.

| Scenario level | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Any incident | 0.71 | 1.00 | 0.83 | 0.42 |
| MEDIUM or higher | 0.78 | 0.58 | 0.67 | 0.17 |

Open: M07 and M11 (ranked too low), B05-B08 and B11 (benign incidents), G07 (correlation split). See `SLOW_GUESSING.md` for the separate set.

## Detection tuning

Same 24 scenario inputs as `BASELINE.md`.

| Scenario level | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Any incident, before | 0.57 | 0.67 | 0.61 | 0.50 |
| Any incident, after | 0.64 | 0.75 | 0.69 | 0.42 |
| MEDIUM or higher, before | 0.67 | 0.33 | 0.44 | 0.17 |
| MEDIUM or higher, after | 0.71 | 0.42 | 0.53 | 0.17 |

- Resolved: M03, M06 (severity), M12 (event name case), B09 (clock difference).
- Worse: B06 (forgotten password) is now HIGH instead of MEDIUM.
- Open: M07-M11 and B05-B08, B11.
- Label change: M06 now expects TH-007, which did not exist when it was labelled.

The changes were designed against these scenarios, including the TH-007 success-ratio guard against B05. The improvement therefore shows that the intended cases now behave as labelled, not that detection would improve this much on unseen data.

## Correlation grouping

11 labelled scenarios in `grouping.json`. A positive is a pair of events that belong in the same group.

| | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Before | 0.66 | 0.94 | 0.78 | 0.66 |
| After | 1.00 | 0.75 | 0.86 | 0.00 |

Precision improved and recall fell. All remaining errors are in G07: slow guessing over 48 minutes is split because of the 30-minute chain cap. The scenarios were written for this change, so they are a regression check rather than independent evidence.

## TH-008 (slow guessing)

| Scenario level | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Any incident | 0.67 | 0.83 | 0.74 | 0.42 |
| MEDIUM or higher | 0.75 | 0.50 | 0.60 | 0.17 |

Resolved: M08. TH-008 was designed with M08 known, so this is in-sample. The false-positive rate on this set is unchanged, but the rule does raise a false alarm on HB02 in `slow_guessing.json`.

## TH-010 (distributed guessing)

| Scenario level | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Any incident | 0.69 | 0.92 | 0.79 | 0.42 |
| MEDIUM or higher | 0.78 | 0.58 | 0.67 | 0.17 |

Resolved: M09. TH-010 was designed with M09 known, so this is in-sample. It raises a false alarm on HB06 in `slow_guessing.json`.

## TH-009 (slow spraying)

| Scenario level | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Any incident | 0.71 | 1.00 | 0.83 | 0.42 |
| MEDIUM or higher | 0.78 | 0.58 | 0.67 | 0.17 |

Resolved: M10. TH-009 was designed with M10 known, so this is in-sample. It raises a false alarm on HB05 in `slow_guessing.json`.
