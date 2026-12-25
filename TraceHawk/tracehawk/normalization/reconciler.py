from copy import deepcopy


def same_underlying_event(first, second):
    """
    Determine whether two records are likely observations
    of the same underlying event from different log sources.
    """

    # Only compare records from different sources.
    if first.get("source") == second.get("source"):
        return False

    # Core event attributes must match.
    if first.get("timestamp") != second.get("timestamp"):
        return False

    if first.get("event_type") != second.get("event_type"):
        return False

    if first.get("username") != second.get("username"):
        return False

    # Different metadata may indicate different operations.
    if first.get("metadata", {}) != second.get("metadata", {}):
        return False

    first_session = first.get("session_id")
    second_session = second.get("session_id")

    first_ip = first.get("source_ip")
    second_ip = second.get("source_ip")

    # Contradictory session or IP values reject the match.
    if (
        first_session
        and second_session
        and first_session != second_session
    ):
        return False

    if first_ip and second_ip and first_ip != second_ip:
        return False

    same_session = (
        first_session is not None
        and first_session == second_session
    )

    same_ip = (
        first_ip is not None
        and first_ip == second_ip
    )

    # Require at least one matching identity/context field.
    return same_session or same_ip


def _source_reference(event):
    """Retain the original source record reference."""

    return {
        "event_id": event.get("event_id"),
        "source_record_id": event.get("source_record_id"),
        "source": event.get("source"),
        "source_ip": event.get("source_ip"),
        "raw_record": deepcopy(event.get("raw_record", {})),
    }


def reconcile_duplicate_events(events):

    annotated = [
        deepcopy(event)
        for event in events
    ]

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

            second = annotated[other_index]

            if second.get("source") in group_sources:
                continue

            if same_underlying_event(first, second):
                group_indices.append(other_index)
                group_sources.add(second.get("source"))

        group = [
            annotated[group_index]
            for group_index in group_indices
        ]

        if len(group) == 1:

            first["is_canonical"] = True
            first["duplicate_event_ids"] = []
            first["source_records"] = [
                _source_reference(first)
            ]

            visited.add(index)
            continue

        duplicate_number += 1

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

        group_id = f"DUP-{duplicate_number:04d}"

        all_event_ids = [
            event["event_id"]
            for event in group
        ]

        source_records = [
            _source_reference(event)
            for event in group
        ]

        sources = sorted({
            event["source"]
            for event in group
        })

        for event in group:

            event["duplicate_group_id"] = group_id
            event["duplicate_sources"] = sources
            event["source_records"] = source_records

            if event["event_id"] == canonical["event_id"]:

                event["is_canonical"] = True
                event["duplicate_event_ids"] = [
                    event_id
                    for event_id in all_event_ids
                    if event_id != canonical["event_id"]
                ]

            else:

                event["is_canonical"] = False
                event["duplicate_of"] = canonical["event_id"]
                event["duplicate_event_ids"] = [
                    event_id
                    for event_id in all_event_ids
                    if event_id != event["event_id"]
                ]

        visited.update(group_indices)

    canonical_events = [
        event
        for event in annotated
        if event.get("is_canonical", True)
    ]

    annotated.sort(
        key=lambda event: event["timestamp"]
    )

    canonical_events.sort(
        key=lambda event: event["timestamp"]
    )

    return annotated, canonical_events