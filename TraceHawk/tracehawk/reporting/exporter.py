import csv
import json
from pathlib import Path
from datetime import datetime, timezone


def serialize_event(event):

    result = event.copy()

    result["timestamp"] = (
        result["timestamp"].isoformat()
    )

    return result


def export_json(data, output_path):

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:

        json.dump(
            data,
            file,
            indent=4,
            default=str
        )


def export_csv(events, output_path):

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "event_id",
        "timestamp",
        "event_type",
        "username",
        "source_ip",
        "session_id",
        "source",
        "severity"
    ]

    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            extrasaction="ignore"
        )

        writer.writeheader()

        for event in events:

            row = serialize_event(event)

            writer.writerow(row)