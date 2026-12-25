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