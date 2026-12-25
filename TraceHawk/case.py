"""Manage incident status.

    python case.py list
    python case.py set IK-0123456789abcdef INVESTIGATING --note "Checking"
"""

import argparse
import json
import sys
from pathlib import Path

from config import load_config
from tracehawk.investigation.cases import (
    STATUSES, load_store, save_store, set_status, apply_status,
)

BASE_DIR = Path(__file__).resolve().parent


def run(arguments, base_dir=BASE_DIR):
    parser = argparse.ArgumentParser(description="Manage incident status.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    change = commands.add_parser("set")
    change.add_argument("key")
    change.add_argument("status", type=str.upper, choices=STATUSES)
    change.add_argument("--note", default="")
    args = parser.parse_args(arguments)

    base_dir = Path(base_dir)
    config = load_config(base_dir / "config.json")
    report_path = base_dir / config.get("reporting", {}).get(
        "output_directory", "data/output"
    ) / "investigation_report.json"
    if not report_path.exists():
        raise ValueError("No report found. Run main.py first.")

    reports = json.loads(report_path.read_text(encoding="utf-8"))
    store_path = base_dir / "data" / "case_status.json"
    cases = load_store(store_path)
    by_key = {report["incident_key"]: report for report in reports}

    if args.command == "set":
        if args.key not in by_key:
            raise ValueError(f"No incident {args.key} in the latest report.")
        set_status(
            cases, args.key, by_key[args.key]["evidence_fingerprints"],
            args.status, args.note,
        )
        save_store(store_path, cases)
        print(f"{args.key} is now {args.status}. Run main.py to update reports.")
        return

    for report in reports:
        apply_status(report, cases)
        review = ", ".join(
            f"{old['incident_key']} was {old['status']}"
            for old in report["needs_review"]
        )
        print(
            f"{report['incident_key']}  {report['incident_id']}  "
            f"{report['severity']['severity']:<8}  {report['status']:<13}  "
            f"{report['username']}" + (f"  NEEDS REVIEW: {review}" if review else "")
        )
    for key, case in sorted(cases.items()):
        if key not in by_key:
            print(f"{key}  not in the latest report  (saved: {case['status']})")


if __name__ == "__main__":
    try:
        run(sys.argv[1:])
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
