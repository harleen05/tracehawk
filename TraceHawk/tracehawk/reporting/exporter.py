import csv
import json
from pathlib import Path


def serialize_event(event):
    """Return a JSON-safe shallow copy of an event."""
    result = dict(event)
    timestamp = result.get("timestamp")
    if hasattr(timestamp, "isoformat"):
        result["timestamp"] = timestamp.isoformat()
    return result


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def neutralize_formula(value):
    """Stop spreadsheet programs treating a text cell as a formula."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def export_json(data, output_path):
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, default=str)


def export_csv(events, output_path):
    """Export every source record, including reconciliation provenance."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "event_id",
        "source_record_id",
        "timestamp",
        "event_type",
        "username",
        "source_ip",
        "session_id",
        "source",
        "severity",
        "is_canonical",
        "duplicate_group_id",
        "duplicate_of",
        "duplicate_event_ids",
        "duplicate_sources",
        "source_records",
    ]

    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            extrasaction="ignore",
        )
        writer.writeheader()

        for event in events:
            row = serialize_event(event)
            for field in (
                "duplicate_event_ids",
                "duplicate_sources",
                "source_records",
            ):
                row[field] = json.dumps(row.get(field, []), default=str)
            writer.writerow({
                key: neutralize_formula(value) for key, value in row.items()
            })
