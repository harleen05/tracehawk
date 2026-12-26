# Slow and distributed guessing set

17 synthetic scenarios (8 malicious, 9 benign) in `slow_guessing.json`, kept separate from the original 24 so their figures stay comparable.

## Baseline (before any new rule)

| Level | TP | FP | FN | TN |
|---|---|---|---|---|
| Any incident | 0 | 0 | 8 | 9 |
| MEDIUM or higher | 0 | 0 | 8 | 9 |

No current rule raises anything on this set.

## How it was labelled

Labels and minimum severities were fixed before any new rule was written, but with the planned thresholds already known. This is therefore not an independent or blind test. Some cases deliberately fall outside the planned windows or thresholds (HM02, HM03, HM05, HM08).

Some benign and malicious cases contain the same kind of event sequence (HB02 and HM01). Authentication logs alone cannot tell them apart.

`expected_rules` is empty because no rule for these patterns exists yet. New rule IDs may be added when rules are built; labels and minimum severities stay fixed.

## After TH-008

| Level | TP | FP | FN | TN |
|---|---|---|---|---|
| Any incident | 1 | 1 | 7 | 8 |
| MEDIUM or higher | 1 | 1 | 7 | 8 |

HM01 is raised. HB02 is a false alarm. HM02, HM03 and HM08 are slow guessing outside the rule's limits and remain missed.

## After TH-010

| Level | TP | FP | FN | TN |
|---|---|---|---|---|
| Any incident | 2 | 2 | 6 | 7 |
| MEDIUM or higher | 2 | 2 | 6 | 7 |

HM04 is also raised. HB06 is a new false alarm. HM05 is distributed guessing outside the window and remains missed.

## After TH-009

| Level | TP | FP | FN | TN |
|---|---|---|---|---|
| Any incident | 4 | 3 | 4 | 6 |
| MEDIUM or higher | 2 | 2 | 6 | 7 |

HM06 and HM07 are also raised, HM07 only at LOW. HB05 is a new false alarm. HM02, HM03, HM05 and HM08 remain missed.
