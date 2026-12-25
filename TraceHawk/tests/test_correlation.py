from datetime import datetime, timezone, timedelta

from tracehawk.correlation.engine import correlate_events


def make_event(
    event_id,
    minute,
    event_type,
    ip=None,
    session=None
):

    return {
        "event_id": event_id,
        "timestamp": datetime(
            2026, 12, 24, 10, minute,
            tzinfo=timezone.utc
        ),
        "event_type": event_type,
        "username": "alice",
        "source_ip": ip,
        "session_id": session
    }


def test_transitive_correlation():

    events = [
        make_event(
            "E1", 0, "login_failed",
            ip="192.168.1.105"
        ),
        make_event(
            "E2", 3, "login_success",
            ip="192.168.1.105",
            session="S101"
        ),
        make_event(
            "E3", 4, "privilege_escalation",
            session="S101"
        ),
        make_event(
            "E4", 5, "file_access",
            session="S101"
        )
    ]

    incidents = correlate_events(events)

    assert len(incidents) == 1

    assert len(incidents[0]["timeline"]) == 4


def test_unrelated_users_are_separate():

    events = [
        make_event(
            "E1", 0, "login_failed",
            ip="192.168.1.105"
        ),
        {
            **make_event(
                "E2", 1, "login_success",
                ip="192.168.1.105"
            ),
            "username": "bob"
        }
    ]

    incidents = correlate_events(events)

    assert len(incidents) == 0