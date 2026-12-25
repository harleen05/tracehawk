from datetime import datetime, timezone

from tracehawk.normalization.reconciler import (
    reconcile_duplicate_events,
)


def make_event(
    event_id,
    source,
    source_ip="192.168.1.105",
    session_id="session_101",
    metadata=None,
    minute=4,
):
    return {
        "event_id": event_id,
        "source_record_id": f"{source.upper()}:{event_id}",
        "timestamp": datetime(
            2026, 12, 24, 10, minute,
            tzinfo=timezone.utc,
        ),
        "event_type": "privilege_escalation",
        "username": "alice",
        "source_ip": source_ip,
        "session_id": session_id,
        "source": source,
        "metadata": metadata or {},
        "raw_record": {"original_id": event_id},
    }


def test_cross_source_duplicate_is_identified():

    auth_event = make_event(
        "AUTH_001",
        "authentication",
    )

    system_event = make_event(
        "SYS_001",
        "system",
        source_ip=None,
    )

    annotated, canonical = reconcile_duplicate_events(
        [auth_event, system_event]
    )

    assert len(annotated) == 2
    assert len(canonical) == 1

    assert canonical[0]["event_id"] == "AUTH_001"
    assert canonical[0]["duplicate_event_ids"] == ["SYS_001"]

    assert set(canonical[0]["duplicate_sources"]) == {
        "authentication",
        "system",
    }


def test_original_records_are_preserved():

    events = [
        make_event("AUTH_001", "authentication"),
        make_event("SYS_001", "system", source_ip=None),
    ]

    annotated, canonical = reconcile_duplicate_events(events)

    assert len(annotated) == 2
    assert all(event.get("raw_record") for event in annotated)

    assert len(
        canonical[0]["source_records"]
    ) == 2


def test_same_source_events_are_not_merged():

    events = [
        make_event("AUTH_001", "authentication"),
        make_event("AUTH_002", "authentication"),
    ]

    annotated, canonical = reconcile_duplicate_events(events)

    assert len(annotated) == 2
    assert len(canonical) == 2


def test_different_sessions_are_not_merged():

    events = [
        make_event("AUTH_001", "authentication"),
        make_event(
            "SYS_001",
            "system",
            session_id="different_session",
        ),
    ]

    _, canonical = reconcile_duplicate_events(events)

    assert len(canonical) == 2


def test_different_timestamps_are_not_merged():

    events = [
        make_event("AUTH_001", "authentication"),
        make_event(
            "SYS_001",
            "system",
            minute=5,
        ),
    ]

    _, canonical = reconcile_duplicate_events(events)

    assert len(canonical) == 2


def test_conflicting_source_ips_are_not_merged():

    events = [
        make_event(
            "AUTH_001",
            "authentication",
            source_ip="192.168.1.105",
        ),
        make_event(
            "SYS_001",
            "system",
            source_ip="10.0.0.25",
        ),
    ]

    _, canonical = reconcile_duplicate_events(events)

    assert len(canonical) == 2