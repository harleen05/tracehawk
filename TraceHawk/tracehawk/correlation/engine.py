"""Group related events and record why they were linked.

Two events are only ever linked for the same username, by one of:

* a shared session ID, up to ``session_window_minutes`` apart, even if the
  source IP changes;
* a shared source IP, up to ``time_window_minutes`` apart. An IP link never
  joins two different sessions, and events without a session ID cannot chain
  into a span longer than ``max_ip_chain_minutes``.
"""

from datetime import timedelta


def _session_link(first, second, gap, window):
    session = first.get("session_id")
    if not session or session != second.get("session_id") or gap > window:
        return None

    reason = f"same user and session {session}"
    first_ip, second_ip = first.get("source_ip"), second.get("source_ip")
    if first_ip and second_ip and first_ip != second_ip:
        reason += f"; source IP differs ({first_ip}, {second_ip})"
    return reason


def _ip_link(first, second, gap, window):
    source_ip = first.get("source_ip")
    if not source_ip or source_ip != second.get("source_ip") or gap > window:
        return None
    return f"same user and source IP {source_ip}"


def correlate_events(
    events,
    time_window_minutes=10,
    session_window_minutes=60,
    max_ip_chain_minutes=30,
):
    events = sorted(
        events,
        key=lambda event: (event["timestamp"], event["event_id"]),
    )
    ip_window = timedelta(minutes=time_window_minutes)
    session_window = timedelta(minutes=session_window_minutes)
    chain_limit = timedelta(minutes=max_ip_chain_minutes)

    candidates = []
    for i, first in enumerate(events):
        for j in range(i + 1, len(events)):
            second = events[j]
            gap = second["timestamp"] - first["timestamp"]
            if gap > max(ip_window, session_window):
                break
            if first["username"] != second["username"]:
                continue

            reason = _session_link(first, second, gap, session_window)
            if reason:
                candidates.append((0, gap, i, j, "session", reason))
                continue

            reason = _ip_link(first, second, gap, ip_window)
            if reason:
                candidates.append((1, gap, i, j, "source_ip", reason))

    # Session links first, then the closest IP links.
    candidates.sort()

    parent = list(range(len(events)))
    sessions = [
        {event["session_id"]} if event.get("session_id") else set()
        for event in events
    ]
    # (earliest, latest) time of the events that have no session ID.
    spans = [
        None if event.get("session_id")
        else (event["timestamp"], event["timestamp"])
        for event in events
    ]

    def find(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    links = []

    for _, gap, i, j, link_type, reason in candidates:
        first_root, second_root = find(i), find(j)
        if first_root == second_root:
            continue

        merged_sessions = sessions[first_root] | sessions[second_root]
        present = [
            span for span in (spans[first_root], spans[second_root]) if span
        ]
        merged_span = (
            (min(s[0] for s in present), max(s[1] for s in present))
            if present else None
        )

        if link_type == "source_ip":
            if len(merged_sessions) > 1:
                continue
            if merged_span and merged_span[1] - merged_span[0] > chain_limit:
                continue

        parent[second_root] = first_root
        sessions[first_root] = merged_sessions
        spans[first_root] = merged_span
        links.append({
            "first_event_id": events[i]["event_id"],
            "second_event_id": events[j]["event_id"],
            "type": link_type,
            "seconds_apart": int(gap.total_seconds()),
            "reason": reason,
        })

    components = {}
    for index, event in enumerate(events):
        components.setdefault(find(index), []).append(event)

    groups = []
    for timeline in components.values():
        if len(timeline) < 2:
            continue

        event_ids = [event["event_id"] for event in timeline]
        members = set(event_ids)
        groups.append({
            "username": timeline[0]["username"],
            "event_ids": event_ids,
            "timeline": timeline,
            "start_time": timeline[0]["timestamp"],
            "end_time": timeline[-1]["timestamp"],
            "links": [
                link for link in links if link["first_event_id"] in members
            ],
        })

    return groups
