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

def test_spray_creates_one_incident_with_all_evidence():
    events = [
        make_event("E1", "alice", 0),
        make_event("E2", "bob", 1),
        make_event("E3", "carol", 2),
        make_event("E4", "carol", 3),
    ]
    group = make_group("carol", events[2:])
    alerts = [make_alert("TH-004", ["E1", "E2", "E3"])]

    incidents = build_incidents(events, alerts, [group])

    assert len(incidents) == 1
    assert incidents[0]["username"] == "multiple"
    assert incidents[0]["affected_users"] == ["alice", "bob", "carol"]
    assert incidents[0]["event_ids"] == ["E1", "E2", "E3", "E4"]


def test_alert_spanning_two_groups_is_not_repeated():
    events = [
        make_event("E1", "alice", 0),
        make_event("E2", "alice", 1),
        make_event("E3", "bob", 2),
        make_event("E4", "bob", 3),
    ]
    groups = [make_group("alice", events[:2]), make_group("bob", events[2:])]
    alerts = [make_alert("TH-004", ["E1", "E3"])]

    incidents = build_incidents(events, alerts, groups)

    assert len(incidents) == 1
    assert len(incidents[0]["alerts"]) == 1


def test_alerts_sharing_evidence_are_combined_without_a_group():
    events = [make_event("E1", "alice", 0)]
    alerts = [make_alert("TH-003", ["E1"]), make_alert("TH-001", ["E1"])]

    incidents = build_incidents(events, alerts, [])

    assert len(incidents) == 1
    assert len(incidents[0]["alerts"]) == 2


def test_unrelated_alerts_stay_separate():
    events = [make_event("E1", "alice", 0), make_event("E2", "bob", 30)]
    alerts = [make_alert("TH-003", ["E1"]), make_alert("TH-003", ["E2"])]

    incidents = build_incidents(events, alerts, [])

    assert [i["username"] for i in incidents] == ["alice", "bob"]


def test_baseline_evidence_does_not_merge_or_stretch_incidents():
    events = [make_event("E1", "alice", 0), make_event("E2", "alice", 40)]
    alerts = [
        make_alert("TH-003", ["E1"]),
        make_alert("TH-005", ["E1", "E2"]),
    ]

    incidents = build_incidents(events, alerts, [])

    assert len(incidents) == 2
    unusual = incidents[1]
    assert unusual["context_event_ids"] == ["E1"]
    assert unusual["event_ids"] == ["E1", "E2"]
    assert unusual["start_time"] == events[1]["timestamp"]
