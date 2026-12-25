from datetime import datetime, timezone, timedelta

from tracehawk.detection.rules import (
    detect_brute_force,
    detect_password_spraying,
    detect_unusual_login_source,
    detect_post_auth_privilege_activity,
)


def make_event(
    event_id,
    timestamp,
    event_type="login_failed",
    username="alice",
    source_ip="192.168.1.105",
    session_id=None,
):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "session_id": session_id,
    }


def make_start():
    return datetime(
        2026, 12, 24, 10, 0,
        tzinfo=timezone.utc,
    )


# ---------------------------------------------------------
# TH-001: BRUTE FORCE
# ---------------------------------------------------------

def test_brute_force_detection():

    start = make_start()

    events = [
        make_event(
            f"EVT{i}",
            start + timedelta(minutes=i),
        )
        for i in range(3)
    ]

    alerts = detect_brute_force(
        events,
        threshold=3,
        window_minutes=5,
    )

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-001"
    assert len(alerts[0]["evidence"]) == 3


def test_no_alert_below_threshold():

    start = make_start()

    events = [
        make_event("EVT1", start),
        make_event("EVT2", start + timedelta(minutes=1)),
    ]

    alerts = detect_brute_force(
        events,
        threshold=3,
        window_minutes=5,
    )

    assert alerts == []


# ---------------------------------------------------------
# TH-004: PASSWORD SPRAYING
# ---------------------------------------------------------

def test_password_spraying_detection():

    start = make_start()

    events = [
        make_event(
            "EVT1",
            start,
            username="alice",
        ),
        make_event(
            "EVT2",
            start + timedelta(minutes=1),
            username="bob",
        ),
        make_event(
            "EVT3",
            start + timedelta(minutes=2),
            username="charlie",
        ),
    ]

    alerts = detect_password_spraying(
        events,
        min_accounts=3,
        window_minutes=5,
    )

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-004"
    assert alerts[0]["username"] == "multiple"


def test_password_spraying_below_account_threshold():

    start = make_start()

    events = [
        make_event("EVT1", start, username="alice"),
        make_event(
            "EVT2",
            start + timedelta(minutes=1),
            username="bob",
        ),
    ]

    alerts = detect_password_spraying(
        events,
        min_accounts=3,
        window_minutes=5,
    )

    assert alerts == []


# ---------------------------------------------------------
# TH-005: UNUSUAL LOGIN SOURCE
# ---------------------------------------------------------

def test_unusual_login_source_detection():

    start = make_start()

    events = [
        make_event(
            "EVT1",
            start,
            event_type="login_success",
            source_ip="192.168.1.105",
        ),
        make_event(
            "EVT2",
            start + timedelta(minutes=10),
            event_type="login_success",
            source_ip="10.0.0.25",
        ),
    ]

    alerts = detect_unusual_login_source(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-005"
    assert alerts[0]["source_ip"] == "10.0.0.25"
    assert len(alerts[0]["evidence"]) == 2


def test_first_login_does_not_trigger_unusual_source():

    start = make_start()

    events = [
        make_event(
            "EVT1",
            start,
            event_type="login_success",
            source_ip="192.168.1.105",
        )
    ]

    alerts = detect_unusual_login_source(events)

    assert alerts == []


# ---------------------------------------------------------
# TH-006: POST-AUTHENTICATION PRIVILEGE ACTIVITY
# ---------------------------------------------------------

def test_post_authentication_privilege_activity():

    start = make_start()

    events = [
        make_event(
            f"EVT{i}",
            start + timedelta(minutes=i),
        )
        for i in range(3)
    ]

    events.append(
        make_event(
            "EVT4",
            start + timedelta(minutes=3),
            event_type="login_success",
            session_id="session_101",
        )
    )

    events.append(
        make_event(
            "EVT5",
            start + timedelta(minutes=4),
            event_type="privilege_escalation",
            session_id="session_101",
        )
    )

    alerts = detect_post_auth_privilege_activity(
        events,
        threshold=3,
        window_minutes=10,
    )

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TH-006"
    assert len(alerts[0]["event_ids"]) == 5


def test_privileged_activity_without_suspicious_authentication():

    start = make_start()

    events = [
        make_event(
            "EVT1",
            start,
            event_type="login_success",
            session_id="session_101",
        ),
        make_event(
            "EVT2",
            start + timedelta(minutes=1),
            event_type="privilege_escalation",
            session_id="session_101",
        ),
    ]

    alerts = detect_post_auth_privilege_activity(
        events,
        threshold=3,
        window_minutes=10,
    )

    assert alerts == []

# ---------------------------------------------------------
# SEPARATE AND SUSTAINED BURSTS
# ---------------------------------------------------------

def failures_at(minutes, usernames=None):
    usernames = usernames or ["alice"] * len(minutes)
    return [
        make_event(
            f"EVT{number}",
            make_start() + timedelta(minutes=minute),
            username=username,
        )
        for number, (minute, username) in enumerate(zip(minutes, usernames))
    ]


def test_brute_force_reports_each_separate_burst():
    alerts = detect_brute_force(failures_at([0, 1, 2, 120, 121, 122]))

    assert [alert["count"] for alert in alerts] == [3, 3]


def test_brute_force_sustained_activity_is_one_alert():
    alerts = detect_brute_force(failures_at([0, 2, 4, 6, 8, 10]))

    assert [alert["count"] for alert in alerts] == [6]


def test_brute_force_slow_failures_do_not_alert():
    assert detect_brute_force(failures_at([0, 6, 12, 18])) == []


def test_password_spraying_reports_each_separate_burst():
    users = ["alice", "bob", "carol"] * 2
    alerts = detect_password_spraying(
        failures_at([0, 1, 2, 120, 121, 122], users)
    )

    assert [alert["count"] for alert in alerts] == [3, 3]


def test_password_spraying_slow_attempts_do_not_alert():
    events = failures_at([0, 6, 12], ["alice", "bob", "carol"])

    assert detect_password_spraying(events) == []
