import json
from pathlib import Path


def load_logs(file_path):
    """
    Load JSON log records from a file.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Log file not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        try:
            records = json.load(file)
        except json.JSONDecodeError as error:
            raise ValueError(
                f"Invalid JSON in {path}"
            ) from error

    if not isinstance(records, list):
        raise ValueError(
            "Log file must contain a JSON array."
        )

    if not all(isinstance(record, dict) for record in records):
        raise ValueError(
            "Every log record must be a JSON object."
        )

    return records