from datetime import datetime, timezone, timedelta

from tracehawk.detection.rules import (
    detect_brute_force,
    detect_password_spraying,
    detect_unusual_login_source,
    detect_post_auth_privilege_activity,
    detect_success_after_spray,
    detect_slow_guessing,
    detect_distributed_guessing,
    detect_slow_spraying,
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


# ---------------------------------------------------------
# CLOCK DIFFERENCES BETWEEN SOURCES
# ---------------------------------------------------------

def sourced(event_id, seconds, source):
    event = make_event(event_id, make_start() + timedelta(seconds=seconds))
    event["source"] = source
    return event


def test_skewed_copies_from_two_sources_count_once():
    events = [
        sourced("A1", 0, "authentication"), sourced("S1", 1, "system"),
        sourced("A2", 60, "authentication"), sourced("S2", 61, "system"),
    ]

    assert detect_brute_force(events) == []


def test_rapid_attempts_from_one_source_all_count():
    events = [sourced(f"A{n}", n, "authentication") for n in range(3)]

    assert len(detect_brute_force(events)) == 1


def test_attempts_outside_tolerance_all_count():
    events = [
        sourced("A1", 0, "authentication"),
        sourced("S1", 10, "system"),
        sourced("A2", 20, "authentication"),
    ]

    assert len(detect_brute_force(events)) == 1


# ---------------------------------------------------------
# TH-007: SUCCESS AFTER PASSWORD SPRAYING
# ---------------------------------------------------------

def spray_then_success(winners, ip="192.168.1.105", after=3):
    events = failures_at([0, 1, 2], ["alice", "bob", "carol"])
    events += [
        make_event(
            f"OK{number}",
            make_start() + timedelta(minutes=after),
            event_type="login_success",
            username=username,
            source_ip=ip,
        )
        for number, username in enumerate(winners)
    ]
    return events


def test_success_on_sprayed_account_alerts():
    alerts = detect_success_after_spray(spray_then_success(["carol"]))

    assert [alert["username"] for alert in alerts] == ["carol"]
    assert len(alerts[0]["event_ids"]) == 4


def test_success_without_prior_failure_alerts():
    alerts = detect_success_after_spray(spray_then_success(["dave"]))

    assert [alert["username"] for alert in alerts] == ["dave"]


def test_success_from_another_address_does_not_alert():
    events = spray_then_success(["carol"], ip="10.0.0.9")

    assert detect_success_after_spray(events) == []


def test_late_success_does_not_alert():
    events = spray_then_success(["carol"], after=30)

    assert detect_success_after_spray(events) == []


def test_shared_gateway_where_most_accounts_succeed_does_not_alert():
    events = spray_then_success(["alice", "bob", "carol"])

    assert detect_success_after_spray(events) == []


def test_known_limit_one_retry_behind_gateway_still_alerts():
    """Indistinguishable from a successful spray using these fields."""
    events = spray_then_success(["alice"])

    assert len(detect_success_after_spray(events)) == 1


# ---------------------------------------------------------
# TH-008: SLOW GUESSING FOLLOWED BY SUCCESS
# ---------------------------------------------------------

def slow_events(failure_minutes, success_minute=55):
    start = make_start()
    events = [
        make_event(f"F{number}", start + timedelta(minutes=minute))
        for number, minute in enumerate(failure_minutes)
    ]
    if success_minute is not None:
        events.append(make_event(
            "S1", start + timedelta(minutes=success_minute), "login_success"
        ))
    return events


def test_slow_guessing_then_success_alerts_once():
    later = make_event(
        "S2", make_start() + timedelta(minutes=58), "login_success"
    )

    alerts = detect_slow_guessing(slow_events([0, 10, 20, 30, 40]) + [later])

    assert [alert["rule_id"] for alert in alerts] == ["TH-008"]
    assert alerts[0]["event_ids"] == ["F0", "F1", "F2", "F3", "F4", "S1"]


def test_slow_guessing_needs_the_threshold():
    assert detect_slow_guessing(slow_events([0, 10, 20, 30])) == []


def test_slow_guessing_ignores_failures_outside_the_window():
    events = slow_events([0, 20, 30, 40, 50], success_minute=61)

    assert detect_slow_guessing(events) == []


def test_slow_guessing_needs_a_success():
    events = slow_events([0, 10, 20, 30, 40], success_minute=None)

    assert detect_slow_guessing(events) == []


def test_slow_guessing_ignores_an_address_used_before():
    earlier = make_event(
        "S0", make_start() - timedelta(days=1), "login_success"
    )

    events = [earlier] + slow_events([0, 10, 20, 30, 40])

    assert detect_slow_guessing(events) == []


def test_slow_guessing_leaves_fast_bursts_to_th002():
    events = slow_events([0, 10, 52, 53, 54])

    assert detect_slow_guessing(events) == []


def test_slow_guessing_does_not_combine_accounts_or_addresses():
    events = slow_events([0, 10, 20])
    start = make_start()
    events.append(make_event("X1", start + timedelta(minutes=30), username="bob"))
    events.append(make_event(
        "X2", start + timedelta(minutes=40), source_ip="198.51.100.9"
    ))

    assert detect_slow_guessing(events) == []



# ---------------------------------------------------------
# TH-010: DISTRIBUTED GUESSING FOLLOWED BY SUCCESS
# ---------------------------------------------------------

def distributed_events(addresses=4, success_minute=5):
    start = make_start()
    events = [
        make_event(
            f"F{number}", start + timedelta(minutes=number),
            source_ip=f"198.51.100.{number + 1}",
        )
        for number in range(addresses)
    ]
    if success_minute is not None:
        events.append(make_event(
            "S1", start + timedelta(minutes=success_minute),
            "login_success", source_ip="198.51.100.99",
        ))
    return events


def test_distributed_guessing_then_success_alerts():
    alerts = detect_distributed_guessing(distributed_events())

    assert [alert["rule_id"] for alert in alerts] == ["TH-010"]
    assert alerts[0]["event_ids"] == ["F0", "F1", "F2", "F3", "S1"]


def test_distributed_guessing_needs_enough_addresses():
    assert detect_distributed_guessing(distributed_events(addresses=3)) == []


def test_distributed_guessing_needs_a_success():
    events = distributed_events(success_minute=None)

    assert detect_distributed_guessing(events) == []


def test_distributed_guessing_ignores_old_failures():
    events = distributed_events(success_minute=16)

    assert detect_distributed_guessing(events) == []


def test_distributed_guessing_ignores_an_address_used_before():
    earlier = make_event(
        "S0", make_start() - timedelta(days=1), "login_success",
        source_ip="198.51.100.99",
    )

    events = [earlier] + distributed_events()

    assert detect_distributed_guessing(events) == []


def test_distributed_guessing_does_not_combine_accounts():
    events = distributed_events()
    events[0]["username"] = "bob"

    assert detect_distributed_guessing(events) == []


# ---------------------------------------------------------
# TH-009: SLOW PASSWORD SPRAYING
# ---------------------------------------------------------

def slow_spray_events(users=("alice", "bob", "carol", "dave"), gap=8):
    start = make_start()
    return [
        make_event(f"F{number}", start + timedelta(minutes=number * gap),
                   username=user)
        for number, user in enumerate(users)
    ]


def spray_success(event_id, user, minute):
    return make_event(
        event_id, make_start() + timedelta(minutes=minute),
        "login_success", username=user,
    )


def test_slow_spraying_alerts_without_a_success():
    alerts = detect_slow_spraying(slow_spray_events())

    assert [alert["rule_id"] for alert in alerts] == ["TH-009"]
    assert alerts[0]["event_ids"] == ["F0", "F1", "F2", "F3"]


def test_slow_spraying_needs_enough_accounts():
    events = slow_spray_events(users=("alice", "bob", "carol"))

    assert detect_slow_spraying(events) == []


def test_slow_spraying_needs_the_accounts_close_enough():
    assert detect_slow_spraying(slow_spray_events(gap=25)) == []


def test_slow_spraying_includes_a_success_as_evidence():
    events = slow_spray_events() + [spray_success("S1", "dave", 26)]

    alerts = detect_slow_spraying(events)

    assert "S1" in alerts[0]["event_ids"]
    assert "dave" in alerts[0]["reason"]


def test_slow_spraying_ignores_a_gateway_where_most_succeed():
    events = slow_spray_events() + [
        spray_success(f"S{number}", user, number * 8 + 1)
        for number, user in enumerate(("alice", "bob", "carol"))
    ]

    assert detect_slow_spraying(events) == []


def test_slow_spraying_leaves_fast_sprays_to_th004():
    assert detect_slow_spraying(slow_spray_events(gap=1)) == []
