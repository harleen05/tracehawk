import json
from pathlib import Path


def load_logs(file_path, allow_invalid_records=False):
    """
    Load JSON log records from a file.

    With allow_invalid_records, entries that are not objects are returned so
    normalisation can set them aside individually.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Log file not found: {path}"
        )

    with path.open("r", encoding="utf-8-sig") as file:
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

    if not allow_invalid_records and not all(
        isinstance(record, dict) for record in records
    ):
        raise ValueError(
            "Every log record must be a JSON object."
        )

    return records