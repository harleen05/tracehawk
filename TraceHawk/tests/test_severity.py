from datetime import datetime, timezone

from tracehawk.investigation.severity import calculate_severity


def make_event(event_id):
    return {
        "event_id": event_id,
        "timestamp": datetime(
            2026, 12, 24, 10, 0,
            tzinfo=timezone.utc,
        ),
        "session_id": "session_101",
        "source_ip": "192.168.1.105",
    }


def make_alert(rule_id, event_ids):
    return {
        "rule_id": rule_id,
        "event_ids": event_ids,
    }


def test_composite_alert_prevents_double_counting():

    events = [
        make_event("E1"),
        make_event("E2"),
        make_event("E3"),
    ]

    alerts = [
        make_alert("TH-001", ["E1", "E2"]),
        make_alert("TH-002", ["E1", "E2", "E3"]),
        make_alert("TH-003", ["E3"]),
        make_alert("TH-006", ["E1", "E2", "E3"]),
    ]

    result = calculate_severity(alerts, events)

    assert result["score"] == 55
    assert result["severity"] == "HIGH"

    assert set(
        result["suppressed_overlapping_rules"]
    ) == {"TH-001", "TH-002", "TH-003"}

    assert len(result["rule_contributions"]) == 1


def test_password_spraying_contributes_to_severity():

    events = [make_event("E1")]

    alerts = [
        make_alert("TH-004", ["E1"])
    ]

    result = calculate_severity(alerts, events)

    assert result["score"] == 25
    assert result["severity"] == "MEDIUM"


def test_no_alerts_produces_low_severity():

    result = calculate_severity([], [])

    assert result["score"] == 0
    assert result["severity"] == "LOW"
    assert result["evidence_quality"] == "LOW"


def test_evidence_quality_reports_evidence_coverage():

    events = [make_event("E1")]

    alerts = [
        make_alert("TH-001", ["E1", "E2"])
    ]

    result = calculate_severity(alerts, events)

    assert result["evidence_coverage"] == 50.0
    assert result["evidence_quality_score"] >= 0


def test_severity_is_capped_at_100():

    events = [
        make_event("E1"),
        make_event("E2"),
    ]

    alerts = [
        make_alert("TH-001", ["E1"]),
        make_alert("TH-002", ["E1"]),
        make_alert("TH-003", ["E1"]),
        make_alert("TH-004", ["E1"]),
        make_alert("TH-005", ["E1"]),
        make_alert("TH-006", ["E1", "E2"]),
    ]

    result = calculate_severity(alerts, events)

    assert result["score"] <= 100

def test_overlapping_alerts_do_not_inflate_evidence_quality():

    events = [make_event("E1"), make_event("E2")]
    one_alert = [make_alert("TH-001", ["E1", "E2"])]
    overlapping_alerts = one_alert + [
        make_alert("TH-002", ["E1", "E2"]),
        make_alert("TH-003", ["E1"]),
    ]

    baseline = calculate_severity(one_alert, events)
    expanded = calculate_severity(overlapping_alerts, events)

    assert expanded["evidence_quality_score"] == baseline["evidence_quality_score"]


def test_successful_brute_force_is_high_without_double_counting():
    events = [make_event("E1"), make_event("E2")]
    alerts = [
        make_alert("TH-001", ["E1"]),
        make_alert("TH-002", ["E1", "E2"]),
    ]

    result = calculate_severity(alerts, events)

    assert (result["score"], result["severity"]) == (50, "HIGH")
    assert result["suppressed_overlapping_rules"] == ["TH-001"]


def test_successful_spray_is_high_without_double_counting():
    events = [make_event("E1"), make_event("E2")]
    alerts = [
        make_alert("TH-004", ["E1"]),
        make_alert("TH-007", ["E1", "E2"]),
    ]

    result = calculate_severity(alerts, events)

    assert (result["score"], result["severity"]) == (55, "HIGH")
    assert result["suppressed_overlapping_rules"] == ["TH-004"]


def test_spray_success_covers_the_success_after_failures_evidence():
    events = [make_event("E1"), make_event("E2")]
    alerts = [
        make_alert("TH-002", ["E1", "E2"]),
        make_alert("TH-007", ["E1", "E2"]),
    ]

    result = calculate_severity(alerts, events)

    assert result["score"] == 55
    assert result["suppressed_overlapping_rules"] == ["TH-002"]
