import json
from datetime import datetime, timezone

from tracehawk.reporting.exporter import export_csv, export_json
from tracehawk.reporting.html_report import generate_html_report


def test_export_csv_includes_source_provenance(tmp_path):
    event = {
        "event_id": "AUTH_0005",
        "source_record_id": "AUTHENTICATION:0005",
        "timestamp": datetime(2026, 12, 24, 10, 4, tzinfo=timezone.utc),
        "event_type": "privilege_escalation",
        "username": "alice",
        "source_ip": "192.168.1.105",
        "session_id": "session_101",
        "source": "authentication",
        "severity": "low",
        "is_canonical": True,
        "duplicate_group_id": "DUP-0001",
        "duplicate_event_ids": ["SYSTEM_0001"],
        "duplicate_sources": ["authentication", "system"],
        "source_records": [
            {"source_record_id": "AUTHENTICATION:0005", "source": "authentication"},
            {"source_record_id": "SYSTEM:0001", "source": "system"},
        ],
    }

    output = tmp_path / "events.csv"
    export_csv([event], output)
    content = output.read_text(encoding="utf-8")

    assert "source_record_id" in content
    assert "AUTHENTICATION:0005" in content
    assert "SYSTEM:0001" in content
    assert "DUP-0001" in content


def test_export_json_preserves_source_records(tmp_path):
    output = tmp_path / "events.json"
    data = [{"event_id": "E1", "source_records": [{"source": "system"}]}]

    export_json(data, output)
    loaded = json.loads(output.read_text(encoding="utf-8"))

    assert loaded[0]["source_records"][0]["source"] == "system"


def test_html_report_displays_provenance_and_evidence_quality(tmp_path):
    report = {
        "incident_id": "INC-0001",
        "username": "alice",
        "start_time": "2026-12-24T10:00:00+00:00",
        "end_time": "2026-12-24T10:04:00+00:00",
        "severity": {
            "score": 55,
            "severity": "HIGH",
            "evidence_quality": "HIGH",
            "evidence_quality_score": 100,
            "evidence_coverage": 100.0,
            "evidence_quality_details": {
                "matched_event_count": 2,
                "referenced_event_count": 2,
                "source_count": 2,
            },
            "rule_contributions": [],
            "suppressed_overlapping_rules": [],
            "reasons": ["Suspicious activity detected."],
        },
        "alerts": [{
            "rule_id": "TH-006",
            "rule_name": "Composite detection",
            "reason": "Suspicious sequence observed.",
            "severity_recommendation": "HIGH",
            "source_ip": "192.168.1.105",
            "evidence": [{
                "event_id": "AUTH_0005",
                "event_type": "privilege_escalation",
                "timestamp": "2026-12-24T10:04:00+00:00",
                "username": "alice",
                "source_ip": "192.168.1.105",
                "source": "authentication",
                "source_record_id": "AUTHENTICATION:0005",
                "source_records": [
                    {"source_record_id": "AUTHENTICATION:0005", "source": "authentication"},
                    {"source_record_id": "SYSTEM:0001", "source": "system"},
                ],
                "duplicate_sources": ["authentication", "system"],
            }],
        }],
        "timeline": [{
            "event_id": "AUTH_0005",
            "event_type": "privilege_escalation",
            "timestamp": "2026-12-24T10:04:00+00:00",
            "username": "alice",
            "source_ip": "192.168.1.105",
            "session_id": "session_101",
            "source": "authentication",
            "source_records": [
                {"source_record_id": "AUTHENTICATION:0005", "source": "authentication"},
                {"source_record_id": "SYSTEM:0001", "source": "system"},
            ],
            "duplicate_sources": ["authentication", "system"],
        }],
    }

    output = tmp_path / "report.html"
    generate_html_report([report], output)
    content = output.read_text(encoding="utf-8")

    assert "Evidence quality" in content
    assert "AUTHENTICATION:0005" in content
    assert "SYSTEM:0001" in content
    assert "authentication, system" in content


def test_html_report_escapes_untrusted_values(tmp_path):
    report = {
        "incident_id": "<script>alert(1)</script>",
        "username": "<img src=x onerror=alert(1)>",
        "severity": {"severity": "LOW", "reasons": []},
        "alerts": [],
        "timeline": [],
    }

    output = tmp_path / "safe.html"
    generate_html_report([report], output)
    content = output.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content
    assert "&lt;img" in content
