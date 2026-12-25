import pytest

from tracehawk.normalization.normalizer import (
    normalize_event
)


def test_normalize_authentication_event():

    record = {
        "timestamp": "2026-12-24T10:00:00Z",
        "event": "login_failed",
        "username": "alice",
        "source_ip": "192.168.1.105"
    }

    result = normalize_event(
        record,
        "authentication"
    )

    assert result["event_type"] == "login_failed"
    assert result["username"] == "alice"
    assert result["source"] == "authentication"


def test_reject_missing_timestamp():

    record = {
        "event": "login_failed",
        "username": "alice"
    }

    with pytest.raises(ValueError):
        normalize_event(record, "authentication")

def test_normalize_events_assigns_source_record_ids_and_preserves_raw_record():

    from tracehawk.normalization.normalizer import normalize_events

    record = {
        "timestamp": "2026-12-24T10:00:00Z",
        "event": "login_failed",
        "username": "alice",
        "source_ip": "192.168.1.105",
    }

    result = normalize_events([record], "authentication")[0]

    assert result["event_id"] == "AUTHENTICATION_0001"
    assert result["source_record_id"] == "AUTHENTICATION:0001"
    assert result["raw_record"] == record


def test_event_names_are_case_insensitive_and_raw_value_is_kept():
    record = {
        "timestamp": "2026-12-24T10:00:00Z",
        "event": " Login_Failed ",
        "username": "alice",
    }

    result = normalize_event(record, "authentication")

    assert result["event_type"] == "login_failed"
    assert result["raw_record"]["event"] == " Login_Failed "
