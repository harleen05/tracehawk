from datetime import datetime, timezone


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp and convert it to UTC."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string.")

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as error:
        raise ValueError(f"Invalid timestamp: {value}") from error

    if timestamp.tzinfo is None:
        raise ValueError("Timestamp must include a timezone.")

    return timestamp.astimezone(timezone.utc)


def normalize_event(record, source):
    """Convert a source-specific log record into the common event schema."""
    timestamp = record.get("timestamp", record.get("time"))
    event_type = record.get("event", record.get("action"))
    username = record.get("username", record.get("user"))

    if not timestamp or not event_type or not username:
        raise ValueError("Missing required event fields.")

    # Event names are matched case-insensitively. raw_record keeps the original.
    if isinstance(event_type, str):
        event_type = event_type.strip().lower()

    return {
        "event_id": None,
        "source_record_id": None,
        "timestamp": parse_timestamp(timestamp),
        "event_type": event_type,
        "username": username,
        "source_ip": record.get("source_ip"),
        "session_id": record.get("session_id", record.get("session")),
        "source": source,
        "severity": "low",
        "metadata": {
            key: value
            for key, value in record.items()
            if key not in {
                "timestamp", "time", "event", "action",
                "username", "user", "source_ip",
                "session_id", "session",
            }
        },
        # Preserve the complete original record for auditability.
        "raw_record": dict(record),
    }


def normalize_events(records, source):
    """Normalise records and assign deterministic source-local identifiers."""
    normalized = []

    for index, record in enumerate(records, start=1):
        event = normalize_event(record, source)
        event["event_id"] = f"{source.upper()}_{index:04d}"
        event["source_record_id"] = f"{source.upper()}:{index:04d}"
        normalized.append(event)

    return normalized
