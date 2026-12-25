"""Build incidents from detection alerts and correlation groups.

Invariants:
* every alert belongs to exactly one incident;
* every event cited as alert evidence appears in that incident's timeline;
* alerts are combined when they share activity evidence or touch the same
  correlation group.
"""


def deduplicate_alerts(alerts):
    """Remove duplicate alerts using their rule and associated event IDs."""
    unique_alerts = {}

    for alert in alerts:
        key = (
            alert.get("rule_id"),
            tuple(sorted(alert.get("event_ids", []))),
        )
        unique_alerts[key] = alert

    return list(unique_alerts.values())


def _linking_event_ids(alert):
    """Return the evidence IDs that may join this alert to other activity.

    TH-005 cites an earlier login as a historical baseline. That event is
    supporting context, so only the unusual login itself links incidents.
    Evidence is ordered by time, so the unusual login is last.
    """
    event_ids = alert.get("event_ids", [])

    if alert.get("rule_id") == "TH-005":
        return set(event_ids[-1:])

    return set(event_ids)


def build_incidents(events, alerts, investigation_groups):
    """Create incidents for alerts, using correlation groups as context."""
    event_map = {event["event_id"]: event for event in events}
    group_ids = [set(group["event_ids"]) for group in investigation_groups]
    alerts = deduplicate_alerts(alerts)

    # Union-find over alert indexes.
    parent = list(range(len(alerts)))

    def find(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    linking = [_linking_event_ids(alert) for alert in alerts]
    touched_groups = [
        {number for number, ids in enumerate(group_ids) if ids & link}
        for link in linking
    ]

    owner = {}
    for index in range(len(alerts)):
        keys = [("event", event_id) for event_id in linking[index]]
        keys += [("group", number) for number in touched_groups[index]]

        for key in keys:
            if key in owner:
                parent[find(index)] = find(owner[key])
            else:
                owner[key] = index

    components = {}
    for index in range(len(alerts)):
        components.setdefault(find(index), []).append(index)

    incidents = []

    for members in components.values():
        member_alerts = [alerts[index] for index in members]

        activity_ids = set()
        evidence_ids = set()
        group_numbers = set()
        for index in members:
            activity_ids |= linking[index]
            evidence_ids |= set(alerts[index].get("event_ids", []))
            group_numbers |= touched_groups[index]
            for number in touched_groups[index]:
                activity_ids |= group_ids[number]

        timeline = sorted(
            (
                event_map[event_id]
                for event_id in activity_ids | evidence_ids
                if event_id in event_map
            ),
            key=lambda event: (event["timestamp"], event["event_id"]),
        )

        # Start and end describe the activity, not historical baselines.
        activity = [
            event for event in timeline
            if event["event_id"] in activity_ids
        ]

        usernames = sorted({
            event["username"] for event in timeline if event.get("username")
        })
        if not usernames:
            usernames = sorted({
                alert.get("username", "unknown") for alert in member_alerts
            })

        incidents.append({
            "username": usernames[0] if len(usernames) == 1 else "multiple",
            "affected_users": usernames,
            "event_ids": sorted(event["event_id"] for event in timeline),
            "context_event_ids": sorted(
                event_id for event_id in evidence_ids - activity_ids
                if event_id in event_map
            ),
            "timeline": timeline,
            "start_time": activity[0]["timestamp"] if activity else None,
            "end_time": activity[-1]["timestamp"] if activity else None,
            "alerts": member_alerts,
            "correlation_links": [
                link
                for number in sorted(group_numbers)
                for link in investigation_groups[number].get("links", [])
            ],
        })

    incidents.sort(
        key=lambda incident: (
            incident["start_time"] is None,
            incident["start_time"],
            incident["username"],
        )
    )
    return incidents
