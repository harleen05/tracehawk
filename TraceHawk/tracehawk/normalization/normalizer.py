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

    try:
        return timestamp.astimezone(timezone.utc)
    except OverflowError as error:
        raise ValueError(f"Timestamp out of range: {value}") from error


def normalize_event(record, source):
    """Convert a source-specific log record into the common event schema."""
    if not isinstance(record, dict):
        raise ValueError("Log record must be a JSON object.")

    timestamp = record.get("timestamp", record.get("time"))
    event_type = record.get("event", record.get("action"))
    username = record.get("username", record.get("user"))

    if not timestamp or not event_type or not username:
        raise ValueError("Missing required event fields.")

    for name, value in (("event type", event_type), ("username", username)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"The {name} must be non-empty text.")

    source_ip = record.get("source_ip")
    if source_ip is not None and not isinstance(source_ip, str):
        raise ValueError("The source IP must be text.")

    session_id = record.get("session_id", record.get("session"))
    if type(session_id) is int:
        session_id = str(session_id)
    if session_id is not None and not isinstance(session_id, str):
        raise ValueError("The session ID must be text or a whole number.")

    # Event names are matched case-insensitively. raw_record keeps the original.
    event_type = event_type.strip().lower()

    return {
        "event_id": None,
        "source_record_id": None,
        "timestamp": parse_timestamp(timestamp),
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip or None,
        "session_id": session_id,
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


def normalize_events(records, source, rejected=None):
    """Normalise records and assign deterministic source-local identifiers.

    Identifiers follow the record's position in its file. An invalid record
    raises ValueError, unless a ``rejected`` list is given to collect it.
    """
    normalized = []

    for index, record in enumerate(records, start=1):
        try:
            event = normalize_event(record, source)
        except ValueError as error:
            if rejected is None:
                raise
            rejected.append({
                "source": source,
                "source_record_id": f"{source.upper()}:{index:04d}",
                "reason": str(error),
                "raw_record": record,
            })
            continue
        event["event_id"] = f"{source.upper()}_{index:04d}"
        event["source_record_id"] = f"{source.upper()}:{index:04d}"
        normalized.append(event)

    return normalized
