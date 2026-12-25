from datetime import datetime, timezone, timedelta

from tracehawk.detection.rules import (
    detect_brute_force
)


def make_event(event_id, timestamp):

    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": "login_failed",
        "username": "alice",
        "source_ip": "192.168.1.105",
        "session_id": None
    }


def test_brute_force_detection():

    start = datetime(
        2026, 12, 24, 10, 0,
        tzinfo=timezone.utc
    )

    events = [
        make_event(
            f"EVT{i}",
            start + timedelta(minutes=i)
        )
        for i in range(3)
    ]

    alerts = detect_brute_force(
        events,
        threshold=3,
        window_minutes=5
    )

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-001"


def test_no_alert_below_threshold():

    start = datetime(
        2026, 12, 24, 10, 0,
        tzinfo=timezone.utc
    )

    events = [
        make_event(
            "EVT1", start
        ),
        make_event(
            "EVT2", start + timedelta(minutes=1)
        )
    ]

    alerts = detect_brute_force(
        events,
        threshold=3,
        window_minutes=5
    )

    assert alerts == []