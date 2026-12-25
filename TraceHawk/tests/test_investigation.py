from datetime import datetime, timezone

from main import build_incidents


def make_event(event_id, username, minute):
    return {
        "event_id": event_id,
        "username": username,
        "timestamp": datetime(
            2026, 12, 24, 10, minute,
            tzinfo=timezone.utc
        ),
        "session_id": "session_1",
        "source_ip": "192.168.1.105",
        "event_type": "authentication",
    }


def make_alert(rule_id, event_ids):
    return {
        "rule_id": rule_id,
        "event_ids": event_ids,
        "description": "Test alert"
    }


def make_group(username, events):
    return {
        "username": username,
        "event_ids": [e["event_id"] for e in events],
        "timeline": events,
        "start_time": events[0]["timestamp"],
        "end_time": events[-1]["timestamp"],
    }


def test_group_without_alerts_creates_no_incident():

    events = [make_event("E1", "bob", 5)]

    group = make_group("bob", events)

    incidents = build_incidents(
        events, [], [group]
    )

    assert incidents == []


def test_alerted_group_creates_one_incident():

    events = [
        make_event("E1", "alice", 0),
        make_event("E2", "alice", 1),
    ]

    group = make_group("alice", events)

    alerts = [
        make_alert("TH-001", ["E1", "E2"])
    ]

    incidents = build_incidents(
        events, alerts, [group]
    )

    assert len(incidents) == 1
    assert incidents[0]["username"] == "alice"
    assert len(incidents[0]["alerts"]) == 1


def test_duplicate_alerts_are_removed():

    events = [
        make_event("E1", "alice", 0),
        make_event("E2", "alice", 1),
    ]

    group = make_group("alice", events)

    alerts = [
        make_alert("TH-001", ["E1", "E2"]),
        make_alert("TH-001", ["E2", "E1"]),
    ]

    incidents = build_incidents(
        events, alerts, [group]
    )

    assert len(incidents) == 1
    assert len(incidents[0]["alerts"]) == 1


def test_unmatched_alert_creates_standalone_incident():

    events = [
        make_event("E1", "alice", 0),
    ]

    alerts = [
        make_alert("TH-003", ["E1"])
    ]

    incidents = build_incidents(
        events, alerts, []
    )

    assert len(incidents) == 1
    assert incidents[0]["username"] == "alice"


def test_incident_timeline_is_chronological():

    events = [
        make_event("E2", "alice", 2),
        make_event("E1", "alice", 0),
    ]

    group = make_group("alice", sorted(
        events, key=lambda e: e["timestamp"]
    ))

    alerts = [
        make_alert("TH-001", ["E1", "E2"])
    ]

    incidents = build_incidents(
        events, alerts, [group]
    )

    timestamps = [
        event["timestamp"]
        for event in incidents[0]["timeline"]
    ]

    assert timestamps == sorted(timestamps)