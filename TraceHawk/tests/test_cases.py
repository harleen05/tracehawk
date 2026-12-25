import json
import shutil
from pathlib import Path

import pytest

import case
from main import main
from tracehawk.investigation.cases import (
    apply_status, evidence_fingerprints, incident_key, load_store, set_status,
)
from tracehawk.reporting.html_report import generate_html_report

ROOT = Path(__file__).resolve().parent.parent


def event(event_id, value):
    return {"event_id": event_id, "source": "authentication",
            "raw_record": {"n": value}}


def report_for(*events):
    fingerprints = evidence_fingerprints(events)
    return {"incident_key": incident_key(fingerprints),
            "evidence_fingerprints": fingerprints}


def test_key_ignores_event_ids_and_order():
    first = report_for(event("A1", 1), event("A2", 2))
    second = report_for(event("A9", 2), event("A8", 1))

    assert first["incident_key"] == second["incident_key"]


def test_context_events_do_not_affect_the_key():
    events = [event("A1", 1), event("A2", 2)]

    assert evidence_fingerprints(events, ["A1"]) == evidence_fingerprints(events[1:])


def test_changed_incident_needs_review_and_keeps_no_status():
    cases = {}
    old = report_for(event("A1", 1))
    set_status(cases, old["incident_key"], old["evidence_fingerprints"],
               "resolved", "Owner confirmed")
    grown = report_for(event("A1", 1), event("A2", 2))

    apply_status(grown, cases)

    assert grown["status"] == "NEW"
    assert grown["needs_review"][0]["status"] == "RESOLVED"


@pytest.mark.parametrize("status,note", [
    ("CONTAINED", ""), ("RESOLVED", "   "), ("CLOSED", "x"),
])
def test_invalid_status_changes_are_refused(status, note):
    cases = {}

    with pytest.raises(ValueError):
        set_status(cases, "IK-1", [], status, note)
    assert cases == {}


def test_damaged_case_file_is_an_error(tmp_path):
    path = tmp_path / "case_status.json"
    path.write_text("{broken", encoding="utf-8")

    with pytest.raises(ValueError):
        load_store(path)


def test_status_survives_a_rerun(tmp_path):
    shutil.copytree(ROOT / "data" / "raw", tmp_path / "data" / "raw")
    shutil.copy(ROOT / "config.json", tmp_path / "config.json")
    report_path = tmp_path / "data" / "output" / "investigation_report.json"

    def read():
        return json.loads(report_path.read_text(encoding="utf-8"))[0]

    main(tmp_path)
    first = read()
    assert first["status"] == "NEW"
    assert not (tmp_path / "data" / "case_status.json").exists()
    assert first["recommendations"]

    case.run(["set", first["incident_key"], "investigating",
              "--note", "<script>x</script>"], tmp_path)
    main(tmp_path)

    assert read()["status"] == "INVESTIGATING"
    html = (report_path.parent / "investigation_report.html").read_text("utf-8")
    assert 'data-status="INVESTIGATING"' in html
    assert "<script>x</script>" not in html


def test_report_without_incidents_has_no_filters(tmp_path):
    generate_html_report([], tmp_path / "r.html")

    assert 'id="filters"' not in (tmp_path / "r.html").read_text("utf-8")
