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

def test_different_sessions_on_one_ip_are_separate():
    events = [
        make_event("E1", 0, "login_success", ip="1.1.1.1", session="A"),
        make_event("E2", 1, "file_access", ip="1.1.1.1", session="A"),
        make_event("E3", 2, "login_success", ip="1.1.1.1", session="B"),
        make_event("E4", 3, "file_access", ip="1.1.1.1", session="B"),
    ]

    groups = correlate_events(events)

    assert [g["event_ids"] for g in groups] == [["E1", "E2"], ["E3", "E4"]]


def test_ip_only_chain_is_limited():
    events = [
        make_event(f"E{n}", n * 8, "page_view", ip="1.1.1.1")
        for n in range(7)
    ]

    groups = correlate_events(events)

    assert len(groups) > 1
    assert all(
        g["end_time"] - g["start_time"] <= timedelta(minutes=30)
        for g in groups
    )


def test_session_links_beyond_the_ip_window():
    events = [
        make_event("E1", 0, "login_success", session="A"),
        make_event("E2", 45, "file_access", session="A"),
    ]

    assert len(correlate_events(events)) == 1


def test_session_link_stops_at_its_window():
    events = [
        make_event("E1", 0, "login_success", session="A"),
        make_event("E2", 45, "file_access", session="A"),
    ]

    assert correlate_events(events, session_window_minutes=30) == []


def test_links_explain_the_grouping():
    events = [
        make_event("E1", 0, "login_success", ip="1.1.1.1", session="A"),
        make_event("E2", 1, "file_access", ip="2.2.2.2", session="A"),
    ]

    link = correlate_events(events)[0]["links"][0]

    assert link["type"] == "session"
    assert "source IP differs" in link["reason"]
    assert link["seconds_apart"] == 60
