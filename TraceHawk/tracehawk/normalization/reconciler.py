from copy import deepcopy


def same_underlying_event(first, second):
    """Return True for conservative cross-source duplicate candidates.

    Timestamp, event type, username and metadata must match. At least one
    stable context identifier (session or IP) must also match. Contradictory
    context identifiers prevent reconciliation.
    """
    if first.get("source") == second.get("source"):
        return False

    if first.get("timestamp") != second.get("timestamp"):
        return False
    if first.get("event_type") != second.get("event_type"):
        return False
    if first.get("username") != second.get("username"):
        return False
    if first.get("metadata", {}) != second.get("metadata", {}):
        return False

    first_session = first.get("session_id")
    second_session = second.get("session_id")
    first_ip = first.get("source_ip")
    second_ip = second.get("source_ip")

    if first_session and second_session and first_session != second_session:
        return False
    if first_ip and second_ip and first_ip != second_ip:
        return False

    same_session = bool(first_session and first_session == second_session)
    same_ip = bool(first_ip and first_ip == second_ip)
    return same_session or same_ip


def _source_reference(event):
    """Build an audit reference to an original source record."""
    return {
        "event_id": event.get("event_id"),
        "source_record_id": event.get("source_record_id"),
        "source": event.get("source"),
        "source_ip": event.get("source_ip"),
        "raw_record": deepcopy(event.get("raw_record", {})),
    }


def reconcile_duplicate_events(events):
    """Annotate probable duplicates and return (all_events, canonical_events).

    Original records are never discarded from the first returned collection.
    Only canonical representatives should be passed into detection/correlation.
    """
    annotated = [deepcopy(event) for event in events]
    visited = set()
    duplicate_number = 0

    for index, first in enumerate(annotated):
        if index in visited:
            continue

        group_indices = [index]
        group_sources = {first.get("source")}

        for other_index in range(index + 1, len(annotated)):
            if other_index in visited:
                continue

            candidate = annotated[other_index]
            candidate_source = candidate.get("source")
            if candidate_source in group_sources:
                continue

            if same_underlying_event(first, candidate):
                group_indices.append(other_index)
                group_sources.add(candidate_source)

        group = [annotated[group_index] for group_index in group_indices]

        if len(group) == 1:
            first["is_canonical"] = True
            first["duplicate_event_ids"] = []
            first["duplicate_sources"] = [first.get("source")]
            first["source_records"] = [_source_reference(first)]
            visited.add(index)
            continue

        duplicate_number += 1
        group_id = f"DUP-{duplicate_number:04d}"

        # Prefer the record with the richest event context. Tie-break by ID.
        group.sort(
            key=lambda event: (
                bool(event.get("source_ip"))
                + bool(event.get("session_id"))
                + bool(event.get("metadata")),
                event.get("event_id", ""),
            ),
            reverse=True,
        )
        canonical = group[0]
        canonical_id = canonical["event_id"]
        all_event_ids = [event["event_id"] for event in group]
        sources = sorted({event.get("source") for event in group})
        source_records = [_source_reference(event) for event in group]

        for event in group:
            event["duplicate_group_id"] = group_id
            event["duplicate_sources"] = sources
            event["source_records"] = source_records

            if event["event_id"] == canonical_id:
                event["is_canonical"] = True
                event["duplicate_event_ids"] = [
                    event_id for event_id in all_event_ids
                    if event_id != canonical_id
                ]
            else:
                event["is_canonical"] = False
                event["duplicate_of"] = canonical_id
                event["duplicate_event_ids"] = [
                    event_id for event_id in all_event_ids
                    if event_id != event["event_id"]
                ]

        visited.update(group_indices)

    annotated.sort(key=lambda event: event["timestamp"])
    canonical_events = [
        event for event in annotated
        if event.get("is_canonical", True)
    ]
    canonical_events.sort(key=lambda event: event["timestamp"])
    return annotated, canonical_events
