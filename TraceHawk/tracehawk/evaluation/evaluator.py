"""Score the detection pipeline against labelled synthetic scenarios."""

import json
from pathlib import Path

from tracehawk.correlation.engine import correlate_events
from tracehawk.detection.rules import run_detection
from tracehawk.investigation.incidents import build_incidents
from tracehawk.investigation.severity import RULE_WEIGHTS, calculate_severity
from tracehawk.normalization.normalizer import normalize_events
from tracehawk.normalization.reconciler import reconcile_duplicate_events

LABELS = {"malicious", "benign"}
SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def load_scenarios(path):
    """Load the dataset and reject labels that would skew the scores."""
    with Path(path).open("r", encoding="utf-8") as file:
        scenarios = json.load(file)["scenarios"]

    seen = set()
    for scenario in scenarios:
        name = scenario.get("id")
        if not name or name in seen:
            raise ValueError(f"Missing or repeated scenario id: {name}")
        seen.add(name)

        if scenario.get("label") not in LABELS:
            raise ValueError(f"{name}: label must be malicious or benign.")

        unknown = set(scenario.get("expected_rules", [])) - set(RULE_WEIGHTS)
        if unknown:
            raise ValueError(f"{name}: unknown rules {sorted(unknown)}")

        minimum = scenario.get("min_severity")
        if scenario["label"] == "malicious" and minimum not in SEVERITY_ORDER:
            raise ValueError(f"{name}: malicious scenarios need min_severity.")

    return scenarios


def run_scenario(scenario, config_path):
    """Run one scenario in isolation through the pipeline."""
    with Path(config_path).open("r", encoding="utf-8") as file:
        config = json.load(file)

    events = (
        normalize_events(scenario.get("authentication", []), "authentication")
        + normalize_events(scenario.get("system", []), "system")
    )
    events.sort(key=lambda event: event["timestamp"])
    _, canonical = reconcile_duplicate_events(events)

    alerts = run_detection(canonical, config_path=config_path)
    groups = correlate_events(
        canonical,
        time_window_minutes=config.get("correlation", {}).get(
            "time_window_minutes", 10
        ),
    )
    severities = [
        calculate_severity(item["alerts"], item["timeline"])["severity"]
        for item in build_incidents(canonical, alerts, groups)
    ]

    return {
        "fired_rules": sorted({alert["rule_id"] for alert in alerts}),
        "highest_severity": max(
            severities, key=SEVERITY_ORDER.index, default=None
        ),
    }


def _ratio(numerator, denominator):
    return round(numerator / denominator, 3) if denominator else None


def score(pairs):
    """Compute metrics from (expected, predicted) boolean pairs."""
    tp = sum(1 for expected, predicted in pairs if expected and predicted)
    fp = sum(1 for expected, predicted in pairs if not expected and predicted)
    fn = sum(1 for expected, predicted in pairs if expected and not predicted)
    tn = sum(
        1 for expected, predicted in pairs if not expected and not predicted
    )

    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
    }


def evaluate(scenarios, config_path):
    results = [
        {**run_scenario(scenario, config_path), "scenario": scenario}
        for scenario in scenarios
    ]

    rules = {
        rule_id: score([
            (
                rule_id in item["scenario"].get("expected_rules", []),
                rule_id in item["fired_rules"],
            )
            for item in results
        ])
        for rule_id in sorted(RULE_WEIGHTS)
    }

    def at_least(item, level):
        severity = item["highest_severity"]
        return bool(severity) and (
            SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(level)
        )

    scenario_level = {
        name: score([
            (item["scenario"]["label"] == "malicious", at_least(item, level))
            for item in results
        ])
        for name, level in (
            ("any_incident", "LOW"),
            ("medium_or_higher", "MEDIUM"),
        )
    }

    details = []
    for item in results:
        scenario = item["scenario"]
        expected = set(scenario.get("expected_rules", []))
        fired = set(item["fired_rules"])
        minimum = scenario.get("min_severity")
        details.append({
            "id": scenario["id"],
            "label": scenario["label"],
            "description": scenario["description"],
            "missed_rules": sorted(expected - fired),
            "unexpected_rules": sorted(fired - expected),
            "highest_severity": item["highest_severity"],
            "min_severity": minimum,
            "under_prioritised": bool(minimum)
            and not at_least(item, minimum),
            "benign_incident": scenario["label"] == "benign"
            and item["highest_severity"] is not None,
        })

    return {
        "scenario_count": len(results),
        "rules": rules,
        "scenario_level": scenario_level,
        "scenarios": details,
    }
