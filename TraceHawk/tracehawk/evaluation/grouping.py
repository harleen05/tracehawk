"""Score correlation grouping against labelled scenarios, pair by pair."""

import json
from itertools import combinations
from pathlib import Path

from tracehawk.correlation.engine import correlate_events
from tracehawk.evaluation.evaluator import score
from tracehawk.normalization.normalizer import normalize_events


def _group_lookup(groups):
    return {
        event_id: number
        for number, group in enumerate(groups)
        for event_id in group
    }


def evaluate_grouping(path, config_path):
    """A positive is a pair of events that belong in the same group."""
    with Path(path).open("r", encoding="utf-8") as file:
        scenarios = json.load(file)["scenarios"]
    with Path(config_path).open("r", encoding="utf-8") as file:
        settings = json.load(file).get("correlation", {})

    pairs = []
    mismatched = []

    for scenario in scenarios:
        events = normalize_events(scenario["events"], "authentication")
        expected = _group_lookup(scenario["expected_groups"])
        predicted = _group_lookup([
            group["event_ids"]
            for group in correlate_events(events, **settings)
        ])

        outcomes = []
        for first, second in combinations(
            [event["event_id"] for event in events], 2
        ):
            outcomes.append(tuple(
                first in lookup
                and second in lookup
                and lookup[first] == lookup[second]
                for lookup in (expected, predicted)
            ))

        pairs.extend(outcomes)
        wrongly_joined = sum(1 for want, got in outcomes if got and not want)
        wrongly_split = sum(1 for want, got in outcomes if want and not got)
        if wrongly_joined or wrongly_split:
            mismatched.append({
                "id": scenario["id"],
                "description": scenario["description"],
                "wrongly_joined_pairs": wrongly_joined,
                "wrongly_split_pairs": wrongly_split,
            })

    return {
        "scenario_count": len(scenarios),
        "pairs": score(pairs),
        "mismatched": mismatched,
    }
