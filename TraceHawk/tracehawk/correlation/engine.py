from datetime import timedelta


def are_related(first, second, time_window_minutes=10):

    if first["username"] != second["username"]:
        return False

    difference = abs(
        first["timestamp"] - second["timestamp"]
    )

    if difference > timedelta(
        minutes=time_window_minutes
    ):
        return False

    same_session = (
        first["session_id"] is not None
        and first["session_id"] == second["session_id"]
    )

    same_ip = (
        first["source_ip"] is not None
        and first["source_ip"] == second["source_ip"]
    )

    return same_session or same_ip


def correlate_events(events, time_window_minutes=10):

    events = sorted(
        events,
        key=lambda event: event["timestamp"]
    )

    adjacency = {
        event["event_id"]: []
        for event in events
    }

    event_map = {
        event["event_id"]: event
        for event in events
    }

    # Build the relationship graph.
    for i in range(len(events)):

        for j in range(i + 1, len(events)):

            first = events[i]
            second = events[j]

            if are_related(
                first,
                second,
                time_window_minutes
            ):

                adjacency[first["event_id"]].append(
                    second["event_id"]
                )

                adjacency[second["event_id"]].append(
                    first["event_id"]
                )

    # Find connected components.
    visited = set()
    incidents = []

    for event in events:

        event_id = event["event_id"]

        if event_id in visited:
            continue

        stack = [event_id]
        component = []

        while stack:

            current = stack.pop()

            if current in visited:
                continue

            visited.add(current)
            component.append(current)

            for neighbour in adjacency[current]:

                if neighbour not in visited:
                    stack.append(neighbour)

        timeline = sorted(
            [event_map[eid] for eid in component],
            key=lambda e: e["timestamp"]
        )

        if len(timeline) < 2:
            continue

        incidents.append({
            "username": timeline[0]["username"],
            "event_ids": component,
            "timeline": timeline,
            "start_time": timeline[0]["timestamp"],
            "end_time": timeline[-1]["timestamp"]
        })

    return incidents