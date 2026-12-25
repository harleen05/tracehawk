from datetime import timedelta


def detect_brute_force(events, threshold=3, window_minutes=5):
    """
    Detect repeated failed logins from one IP
    against one username within a time window.
    """

    alerts = []

    failed_events = [
        event for event in events
        if event["event_type"] == "login_failed"
        and event["source_ip"]
    ]

    groups = {}

    for event in failed_events:
        key = (
            event["source_ip"],
            event["username"]
        )

        groups.setdefault(key, []).append(event)

    for (ip, username), records in groups.items():

        records.sort(key=lambda e: e["timestamp"])

        for start in range(len(records)):

            window = [
                event for event in records[start:]
                if event["timestamp"] - records[start]["timestamp"]
                <= timedelta(minutes=window_minutes)
            ]

            if len(window) >= threshold:

                alerts.append({
                    "rule_id": "TH-001",
                    "rule_name": "Repeated authentication failures",
                    "username": username,
                    "source_ip": ip,
                    "event_ids": [
                        event["event_id"] for event in window
                    ],
                    "count": len(window),
                    "reason": (
                        f"{len(window)} failed login attempts "
                        f"within {window_minutes} minutes."
                    )
                })

                break

    return alerts


def detect_success_after_failures(
    events,
    threshold=3,
    window_minutes=5
):
    """
    Detect a successful login following repeated
    failures for the same user and source IP.
    """

    alerts = []

    for success in events:

        if success["event_type"] != "login_success":
            continue

        failures = [
            event for event in events
            if event["event_type"] == "login_failed"
            and event["username"] == success["username"]
            and event["source_ip"] == success["source_ip"]
            and timedelta(0)
            <= success["timestamp"] - event["timestamp"]
            <= timedelta(minutes=window_minutes)
        ]

        if len(failures) >= threshold:

            alerts.append({
                "rule_id": "TH-002",
                "rule_name": "Successful login after repeated failures",
                "username": success["username"],
                "source_ip": success["source_ip"],
                "event_ids": [
                    event["event_id"] for event in failures
                ] + [success["event_id"]],
                "count": len(failures),
                "reason": (
                    f"Successful login occurred after "
                    f"{len(failures)} failures."
                )
            })

    return alerts


def detect_privileged_activity(events):
    """
    Detect privileged operations for investigation.
    This is a signal, not proof of malicious activity.
    """

    alerts = []

    for event in events:

        if event["event_type"] in {
            "privilege_escalation",
            "file_access"
        }:

            alerts.append({
                "rule_id": "TH-003",
                "rule_name": "Privileged or sensitive activity",
                "username": event["username"],
                "source_ip": event["source_ip"],
                "event_ids": [event["event_id"]],
                "count": 1,
                "reason": (
                    f"Sensitive activity detected: "
                    f"{event['event_type']}."
                )
            })

    return alerts


def run_detection(events):
    """
    Run all available detection rules.
    """

    alerts = []

    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_success_after_failures(events))
    alerts.extend(detect_privileged_activity(events))

    return alerts