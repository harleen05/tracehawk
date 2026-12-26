import json
from pathlib import Path

import pytest

from tracehawk.evaluation.evaluator import (
    evaluate, load_scenarios, run_scenario, score,
)

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "data" / "evaluation" / "scenarios.json"
CONFIG = str(ROOT / "config.json")


def test_score_computes_known_values():
    pairs = [(True, True)] * 3 + [(False, True), (True, False), (False, False)]
    result = score(pairs)

    assert (result["tp"], result["fp"], result["fn"], result["tn"]) == (3, 1, 1, 1)
    assert result["precision"] == 0.75
    assert result["recall"] == 0.75
    assert result["f1"] == 0.75
    assert result["false_positive_rate"] == 0.5


def test_score_leaves_undefined_metrics_empty():
    result = score([(False, False)])

    assert result["precision"] is None
    assert result["recall"] is None
    assert result["f1"] is None


def test_dataset_contains_both_labels():
    labels = {scenario["label"] for scenario in load_scenarios(DATASET)}

    assert labels == {"malicious", "benign"}


def test_dataset_rejects_unknown_rule(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"scenarios": [{
        "id": "X", "label": "benign", "expected_rules": ["TH-999"],
    }]}), encoding="utf-8")

    with pytest.raises(ValueError):
        load_scenarios(bad)


def test_evaluation_is_reproducible_and_counts_every_scenario():
    scenarios = load_scenarios(DATASET)
    first = evaluate(scenarios, CONFIG)

    assert first == evaluate(scenarios, CONFIG)
    for result in first["rules"].values():
        total = sum(result[key] for key in ("tp", "fp", "fn", "tn"))
        assert total == len(scenarios)


def test_grouping_labels_reference_real_events_once():
    path = ROOT / "data" / "evaluation" / "grouping.json"
    scenarios = json.loads(path.read_text(encoding="utf-8"))["scenarios"]

    for scenario in scenarios:
        ids = [i for group in scenario["expected_groups"] for i in group]
        assert sorted(ids) == [
            f"AUTHENTICATION_{n:04d}"
            for n in range(1, len(scenario["events"]) + 1)
        ]


def test_slow_guessing_set_is_separate_and_has_both_labels():
    hard = load_scenarios(ROOT / "data" / "evaluation" / "slow_guessing.json")
    original = {scenario["id"] for scenario in load_scenarios(DATASET)}

    assert not original & {scenario["id"] for scenario in hard}
    assert {scenario["label"] for scenario in hard} == {"malicious", "benign"}
    assert evaluate(hard, CONFIG)["scenario_count"] == len(hard)


def test_slow_guessing_is_raised_at_medium_by_the_pipeline():
    scenario = next(s for s in load_scenarios(DATASET) if s["id"] == "M08")

    result = run_scenario(scenario, CONFIG)

    assert result == {"fired_rules": ["TH-008"], "highest_severity": "MEDIUM"}


def test_distributed_guessing_is_raised_at_medium_by_the_pipeline():
    scenario = next(s for s in load_scenarios(DATASET) if s["id"] == "M09")

    result = run_scenario(scenario, CONFIG)

    assert result == {"fired_rules": ["TH-010"], "highest_severity": "MEDIUM"}


def test_slow_spraying_is_raised_at_low_by_the_pipeline():
    scenario = next(s for s in load_scenarios(DATASET) if s["id"] == "M10")

    result = run_scenario(scenario, CONFIG)

    assert result == {"fired_rules": ["TH-009"], "highest_severity": "LOW"}
