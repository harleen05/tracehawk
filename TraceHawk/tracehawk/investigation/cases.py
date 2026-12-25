"""Stable incident keys and analyst-controlled incident status.

Status is only ever changed by an explicit analyst command (case.py). The
pipeline reads saved status and never writes it.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("NEW", "INVESTIGATING", "CONTAINED", "RESOLVED")
NOTE_REQUIRED = {"CONTAINED", "RESOLVED"}


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def evidence_fingerprints(timeline, context_event_ids=()):
    """Hash each source record behind the incident's activity events.

    Content is hashed, not file position, so reordering or prepending log
    records does not change the result.
    """
    fingerprints = set()

    for event in timeline:
        if event.get("event_id") in context_event_ids:
            continue
        records = event.get("source_records") or [event]
        for record in records:
            content = json.dumps(
                [record.get("source"), record.get("raw_record")],
                sort_keys=True,
                default=str,
            )
            fingerprints.add(_digest(content)[:20])

    return sorted(fingerprints)


def incident_key(fingerprints):
    return "IK-" + _digest("|".join(fingerprints))[:16]


def load_store(path):
    """Read saved cases. A damaged file raises so it is never overwritten."""
    path = Path(path)
    if not path.exists():
        return {}

    try:
        cases = json.loads(path.read_text(encoding="utf-8-sig"))["cases"]
        for case in cases.values():
            if case["status"] not in STATUSES:
                raise ValueError(f"unknown status {case['status']!r}")
            case["fingerprints"], case["history"]
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"Case file {path} is damaged: {error}") from error

    return cases


def save_store(path, cases):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps({"version": 1, "cases": cases}, indent=2),
        encoding="utf-8",
    )
    os.replace(temporary, path)


def set_status(cases, key, fingerprints, status, note=""):
    """Record an analyst's decision, keeping earlier history."""
    status = status.upper()
    note = note.strip()

    if status not in STATUSES:
        raise ValueError(f"Status must be one of {', '.join(STATUSES)}.")
    if status in NOTE_REQUIRED and not note:
        raise ValueError(f"{status} needs a note saying what was done.")

    case = cases.setdefault(key, {"history": []})
    case["status"] = status
    case["fingerprints"] = list(fingerprints)
    case["history"].append({
        "status": status,
        "note": note,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })


def apply_status(report, cases):
    """Attach saved status to a report that already has its key."""
    case = cases.get(report["incident_key"])
    fingerprints = set(report["evidence_fingerprints"])

    report["status"] = case["status"] if case else "NEW"
    report["status_history"] = case["history"] if case else []
    # A changed incident is flagged; an old decision is not carried over.
    report["needs_review"] = [] if case else [
        {
            "incident_key": key,
            "status": other["status"],
            "history": other["history"],
        }
        for key, other in sorted(cases.items())
        if fingerprints & set(other["fingerprints"])
    ]
