import csv
import json
import shutil
from pathlib import Path

import pytest

from config import load_config, validate_config
from main import main
from tracehawk.normalization.normalizer import normalize_events
from tracehawk.reporting.exporter import export_csv

ROOT = Path(__file__).resolve().parent.parent
GOOD = {"timestamp": "2026-12-24T10:00:00Z", "event": "login_failed",
        "username": "alice"}


@pytest.mark.parametrize("bad", [
    "not an object",
    {**GOOD, "timestamp": "yesterday"},
    {**GOOD, "timestamp": "2026-12-24T10:00:00"},
    {**GOOD, "username": ["alice"]},
    {**GOOD, "event": 5},
    {**GOOD, "source_ip": 10},
    {**GOOD, "session_id": {}},
])
def test_invalid_record_is_set_aside_and_positions_are_kept(bad):
    rejected = []

    events = normalize_events([bad, GOOD], "authentication", rejected)

    assert [e["source_record_id"] for e in events] == ["AUTHENTICATION:0002"]
    assert rejected[0]["source_record_id"] == "AUTHENTICATION:0001"
    assert rejected[0]["raw_record"] == bad


def test_invalid_record_still_raises_without_a_collector():
    with pytest.raises(ValueError):
        normalize_events(["x"], "authentication")


def test_shipped_config_is_valid():
    assert load_config()["detection"]["failed_login_threshold"] == 3


@pytest.mark.parametrize("config", [
    {"detection": {"failed_login_threshold": 0}},
    {"detection": {"failed_login_threshold": "3"}},
    {"detection": {"faild_login_threshold": 3}},
    {"detection": {"spray_max_success_ratio": 2}},
    {"correlation": {"time_window_minutes": -1}},
    {"reporting": {"output_directory": ""}},
    {"detektion": {}},
])
def test_invalid_config_is_rejected(config):
    with pytest.raises(ValueError):
        validate_config(config)


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(A1)"])
def test_csv_neutralizes_formulas_without_changing_the_event(tmp_path, value):
    event = {"username": value}

    export_csv([event], tmp_path / "events.csv")

    with (tmp_path / "events.csv").open(encoding="utf-8", newline="") as file:
        assert next(csv.DictReader(file))["username"] == "'" + value
    assert event["username"] == value


def test_pipeline_runs_from_another_folder_and_reports_rejections(
    tmp_path, monkeypatch
):
    project = tmp_path / "project"
    shutil.copytree(ROOT / "data" / "raw", project / "data" / "raw")
    shutil.copy(ROOT / "config.json", project / "config.json")

    auth_path = project / "data" / "raw" / "auth_logs.json"
    records = json.loads(auth_path.read_text(encoding="utf-8"))
    records.append({**GOOD, "timestamp": "broken"})
    # Windows tools often add a byte order mark.
    auth_path.write_text(json.dumps(records), encoding="utf-8-sig")

    monkeypatch.chdir(tmp_path)
    main(project)

    output = project / "data" / "output"
    rejected = json.loads((output / "rejected_records.json").read_text("utf-8"))
    incidents = json.loads(
        (output / "investigation_report.json").read_text("utf-8")
    )
    assert [r["source_record_id"] for r in rejected] == ["AUTHENTICATION:0007"]
    assert incidents[0]["severity"]["score"] == 55
    html = (output / "investigation_report.html").read_text("utf-8")
    assert "1 invalid log record(s) were excluded" in html
    assert "AUTHENTICATION:0007" in (output / "tracehawk.log").read_text("utf-8")
