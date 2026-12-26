"""Run the labelled evaluation: python evaluate.py"""

from pathlib import Path

from tracehawk.evaluation.evaluator import evaluate, load_scenarios
from tracehawk.evaluation.grouping import evaluate_grouping
from tracehawk.reporting.exporter import export_json

ROOT = Path(__file__).resolve().parent


def _row(name, result):
    values = [
        "n/a" if result[key] is None else f"{result[key]:.2f}"
        for key in ("precision", "recall", "f1", "false_positive_rate")
    ]
    counts = [str(result[key]) for key in ("tp", "fp", "fn", "tn")]
    return f"{name:<18}" + "".join(f"{v:>5}" for v in counts) + "".join(
        f"{v:>8}" for v in values
    )


def main():
    report = evaluate(
        load_scenarios(ROOT / "data" / "evaluation" / "scenarios.json"),
        str(ROOT / "config.json"),
    )
    header = f"{'':<18}{'TP':>5}{'FP':>5}{'FN':>5}{'TN':>5}" + "".join(
        f"{h:>8}" for h in ("Prec", "Recall", "F1", "FPR")
    )

    print(f"Synthetic scenarios: {report['scenario_count']}\n")
    print("Per rule (did the rule fire in the scenario?)")
    print(header)
    for name, result in report["rules"].items():
        print(_row(name, result))

    print("\nPer scenario (was a malicious scenario raised?)")
    print(header)
    for name, result in report["scenario_level"].items():
        print(_row(name, result))

    print("\nDisagreements with labels")
    for item in report["scenarios"]:
        notes = []
        if item["missed_rules"]:
            notes.append("missed " + ", ".join(item["missed_rules"]))
        if item["unexpected_rules"]:
            notes.append("unexpected " + ", ".join(item["unexpected_rules"]))
        if item["under_prioritised"]:
            notes.append(
                f"severity {item['highest_severity'] or 'none'}, "
                f"needs {item['min_severity']}"
            )
        if item["benign_incident"]:
            notes.append(f"benign incident ({item['highest_severity']})")
        if notes:
            print(f"  {item['id']} {item['description']}: {'; '.join(notes)}")

    grouping = evaluate_grouping(
        ROOT / "data" / "evaluation" / "grouping.json",
        str(ROOT / "config.json"),
    )
    report["grouping"] = grouping
    print(
        f"\nCorrelation grouping ({grouping['scenario_count']} scenarios, "
        "scored per pair of events)"
    )
    print(header)
    print(_row("event pairs", grouping["pairs"]))
    for item in grouping["mismatched"]:
        print(
            f"  {item['id']} {item['description']}: "
            f"{item['wrongly_joined_pairs']} wrongly joined, "
            f"{item['wrongly_split_pairs']} wrongly split"
        )

    slow = evaluate(
        load_scenarios(ROOT / "data" / "evaluation" / "slow_guessing.json"),
        str(ROOT / "config.json"),
    )
    report["slow_guessing"] = slow
    print(f"\nSlow and distributed guessing set ({slow['scenario_count']} scenarios)")
    print(header)
    for name, result in slow["scenario_level"].items():
        print(_row(name, result))
    for item in slow["scenarios"]:
        if item["under_prioritised"] or item["benign_incident"]:
            outcome = item["highest_severity"] or "none"
            wanted = item["min_severity"] or "no incident"
            print(f"  {item['id']} {item['description']}: {outcome}, wants {wanted}")

    output = ROOT / "data" / "output" / "evaluation_report.json"
    export_json(report, str(output))
    print(f"\nSaved: {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
