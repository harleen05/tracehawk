import pytest

from tracehawk.ingestion.loader import load_logs


def test_load_valid_json(tmp_path):

    file = tmp_path / "logs.json"

    file.write_text(
        '[{"event": "login_failed"}]',
        encoding="utf-8"
    )

    records = load_logs(file)

    assert len(records) == 1
    assert records[0]["event"] == "login_failed"


def test_missing_file():

    with pytest.raises(FileNotFoundError):
        load_logs("missing_file.json")


def test_invalid_json(tmp_path):

    file = tmp_path / "invalid.json"

    file.write_text(
        "{invalid json}",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        load_logs(file)