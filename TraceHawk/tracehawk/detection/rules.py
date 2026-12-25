import json
from pathlib import Path
from datetime import timedelta


PRIVILEGED_EVENTS = {
    "privilege_escalation",
    "file_access",
}


def event_evidence(event):
    """Create a JSON-serialisable evidence record with provenance."""
    timestamp = event["timestamp"]
    return {
        "event_id": event["event_id"],
        "event_type": event["event_type"],
        "timestamp": timestamp.isoformat() if hasattr(timestamp, "isoformat") else str(timestamp),
        "username": event.get("username"),
        "source_ip": event.get("source_ip"),
        "source": event.get("source"),
        "source_record_id": event.get("source_record_id"),
        "is_canonical": event.get("is_canonical", True),
        "duplicate_group_id": event.get("duplicate_group_id"),
        "duplicate_event_ids": event.get("duplicate_event_ids", []),
        "duplicate_sources": event.get("duplicate_sources", []),
        "source_records": event.get("source_records", []),
    }


def make_alert(
    rule_id,
    rule_name,
    username,
    source_ip,
    evidence_events,
    reason,
    severity_recommendation,
):
    """Create a consistent, explainable alert."""

    evidence_events = sorted(
        evidence_events,
        key=lambda event: event["timestamp"],
    )

    trigger = evidence_events[-1]

    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "username": username,
        "source_ip": source_ip,
        "timestamp": (
            trigger["timestamp"].isoformat()
            if hasattr(trigger["timestamp"], "isoformat")
            else str(trigger["timestamp"])
        ),
        "event_ids": [
            event["event_id"]
            for event in evidence_events
        ],
        "count": len(evidence_events),
        "reason": reason,
        "evidence": [
            event_evidence(event)
            for event in evidence_events
        ],
        "severity_recommendation": severity_recommendation,
    }


def find_bursts(records, window, qualifies):
    """Yield each separate burst of time-ordered records that qualifies.

    A burst starts when the records within ``window`` of a starting record
    satisfy ``qualifies``. It then continues while each following record is
    no more than ``window`` after the previous one, so sustained activity
    raises one alert and a later, separate burst raises another.
    """
    start = 0

    while start < len(records):
        end = start

        while (
            end + 1 < len(records)
            and records[end + 1]["timestamp"] - records[start]["timestamp"]
            <= window
        ):
            end += 1

        if not qualifies(records[start:end + 1]):
            start += 1
            continue

        while (
            end + 1 < len(records)
            and records[end + 1]["timestamp"] - records[end]["timestamp"]
            <= window
        ):
            end += 1

        yield records[start:end + 1]
        start = end + 1


# ---------------------------------------------------------
# TH-001: BRUTE FORCE DETECTION
# ---------------------------------------------------------

def detect_brute_force(events, threshold=3, window_minutes=5):
    """
    Detect repeated failed logins from one IP
    against one username within a time window.
    """

    alerts = []

    failed_events = [
        event for event in events
        if event["event_type"] == "login_failed"
        and event.get("source_ip")
    ]

    groups = {}

    for event in failed_events:
        key = (
            event["source_ip"],
            event["username"],
        )

        groups.setdefault(key, []).append(event)

    for (ip, username), records in groups.items():

        records.sort(key=lambda event: event["timestamp"])

        for burst in find_bursts(
            records,
            timedelta(minutes=window_minutes),
            lambda window: len(window) >= threshold,
        ):

            alerts.append(
                make_alert(
                    rule_id="TH-001",
                    rule_name="Repeated authentication failures",
                    username=username,
                    source_ip=ip,
                    evidence_events=burst,
                    reason=(
                        f"{len(burst)} failed login attempts in one burst "
                        f"(threshold: {threshold} within "
                        f"{window_minutes} minutes)."
                    ),
                    severity_recommendation="MEDIUM",
                )
            )

    return alerts


# ---------------------------------------------------------
# TH-002: SUCCESS AFTER REPEATED FAILURES
# ---------------------------------------------------------

def detect_success_after_failures(
    events,
    threshold=3,
    window_minutes=5,
):
    """
    Detect successful authentication following repeated
    failures for the same user and source IP.
    """

    alerts = []

    for success in events:

        if success["event_type"] != "login_success":
            continue

        failures = [
            event for event in events
            if (
                event["event_type"] == "login_failed"
                and event["username"] == success["username"]
                and event["source_ip"] == success["source_ip"]
                and timedelta(0)
                <= success["timestamp"] - event["timestamp"]
                <= timedelta(minutes=window_minutes)
            )
        ]

        if len(failures) >= threshold:

            evidence = sorted(
                failures + [success],
                key=lambda event: event["timestamp"],
            )

            alerts.append(
                make_alert(
                    rule_id="TH-002",
                    rule_name="Successful login after repeated failures",
                    username=success["username"],
                    source_ip=success["source_ip"],
                    evidence_events=evidence,
                    reason=(
                        f"Successful login occurred after "
                        f"{len(failures)} failures."
                    ),
                    severity_recommendation="HIGH",
                )
            )

    return alerts


# ---------------------------------------------------------
# TH-003: PRIVILEGED OR SENSITIVE ACTIVITY
# ---------------------------------------------------------

def detect_privileged_activity(events):
    """
    Detect privileged operations for investigation.

    This is a contextual signal, not proof of malicious activity.
    """

    alerts = []

    for event in events:

        if event["event_type"] in PRIVILEGED_EVENTS:

            alerts.append(
                make_alert(
                    rule_id="TH-003",
                    rule_name="Privileged or sensitive activity",
                    username=event["username"],
                    source_ip=event.get("source_ip"),
                    evidence_events=[event],
                    reason=(
                        f"Sensitive activity detected: "
                        f"{event['event_type']}."
                    ),
                    severity_recommendation="LOW",
                )
            )

    return alerts


# ---------------------------------------------------------
# TH-004: PASSWORD SPRAYING
# ---------------------------------------------------------

def detect_password_spraying(
    events,
    min_accounts=3,
    window_minutes=5,
):
    """
    Detect failed authentication attempts against multiple
    usernames from the same source IP within a time window.
    """

    alerts = []

    failed_events = [
        event for event in events
        if (
            event["event_type"] == "login_failed"
            and event.get("source_ip")
            and event.get("username")
        )
    ]

    ip_groups = {}

    for event in failed_events:
        ip_groups.setdefault(
            event["source_ip"], []
        ).append(event)

    for ip, records in ip_groups.items():

        records.sort(key=lambda event: event["timestamp"])

        for burst in find_bursts(
            records,
            timedelta(minutes=window_minutes),
            lambda window: (
                len({event["username"] for event in window}) >= min_accounts
            ),
        ):

            usernames = sorted({event["username"] for event in burst})

            alerts.append(
                make_alert(
                    rule_id="TH-004",
                    rule_name="Possible password spraying",
                    username="multiple",
                    source_ip=ip,
                    evidence_events=burst,
                    reason=(
                        f"Failed authentication attempts against "
                        f"{len(usernames)} different accounts from one IP "
                        f"in one burst (threshold: {min_accounts} within "
                        f"{window_minutes} minutes). "
                        f"Accounts: {', '.join(usernames)}."
                    ),
                    severity_recommendation="HIGH",
                )
            )

    return alerts


# ---------------------------------------------------------
# TH-005: UNUSUAL LOGIN SOURCE
# ---------------------------------------------------------

def detect_unusual_login_source(events):
    """
    Detect a successful login from a source IP not previously
    observed for that user in the available successful-login history.

    A first-ever login is not flagged because no baseline exists.
    """

    alerts = []

    successful_events = [
        event for event in events
        if (
            event["event_type"] == "login_success"
            and event.get("username")
            and event.get("source_ip")
        )
    ]

    successful_events.sort(
        key=lambda event: event["timestamp"]
    )

    known_sources = {}

    for event in successful_events:

        username = event["username"]
        source_ip = event["source_ip"]

        previous_ips = known_sources.get(username, set())

        if previous_ips and source_ip not in previous_ips:

            previous_events = [
                previous
                for previous in successful_events
                if (
                    previous["username"] == username
                    and previous["timestamp"] < event["timestamp"]
                    and previous["source_ip"] in previous_ips
                )
            ]

            # Keep the latest previous successful login as baseline evidence.
            baseline = max(
                previous_events,
                key=lambda previous: previous["timestamp"],
            )

            alerts.append(
                make_alert(
                    rule_id="TH-005",
                    rule_name="Unusual successful login source",
                    username=username,
                    source_ip=source_ip,
                    evidence_events=[baseline, event],
                    reason=(
                        f"Successful login from previously unobserved "
                        f"IP {source_ip}. Earlier observed source: "
                        f"{baseline['source_ip']}."
                    ),
                    severity_recommendation="MEDIUM",
                )
            )

        known_sources.setdefault(username, set()).add(source_ip)

    return alerts


# ---------------------------------------------------------
# TH-006: POST-AUTHENTICATION PRIVILEGE ACTIVITY
# ---------------------------------------------------------

def detect_post_auth_privilege_activity(
    events,
    threshold=3,
    window_minutes=10,
):
    """
    Detect privileged activity following suspicious authentication.

    Requires:
    1. Repeated failures before a successful login.
    2. Privileged activity after that successful login.
    3. Matching user and session, or matching user and source IP
       when session information is unavailable.
    """

    alerts = []

    for success in events:

        if success["event_type"] != "login_success":
            continue

        failures = [
            event for event in events
            if (
                event["event_type"] == "login_failed"
                and event["username"] == success["username"]
                and event["source_ip"] == success["source_ip"]
                and timedelta(0)
                <= success["timestamp"] - event["timestamp"]
                <= timedelta(minutes=window_minutes)
            )
        ]

        if len(failures) < threshold:
            continue

        privileged_events = []

        for event in events:

            if event["event_type"] not in PRIVILEGED_EVENTS:
                continue

            if event["username"] != success["username"]:
                continue

            time_after_login = (
                event["timestamp"] - success["timestamp"]
            )

            if not (
                timedelta(0)
                <= time_after_login
                <= timedelta(minutes=window_minutes)
            ):
                continue

            success_session = success.get("session_id")
            event_session = event.get("session_id")

            if success_session and event_session:
                same_context = (
                    success_session == event_session
                )
            else:
                same_context = (
                    success.get("source_ip") is not None
                    and success.get("source_ip")
                    == event.get("source_ip")
                )

            if same_context:
                privileged_events.append(event)

        if privileged_events:

            evidence = (
                failures
                + [success]
                + privileged_events
            )

            evidence = sorted(
                {
                    event["event_id"]: event
                    for event in evidence
                }.values(),
                key=lambda event: event["timestamp"],
            )

            alerts.append(
                make_alert(
                    rule_id="TH-006",
                    rule_name="Privilege activity after suspicious authentication",
                    username=success["username"],
                    source_ip=success.get("source_ip"),
                    evidence_events=evidence,
                    reason=(
                        f"Privileged activity followed a successful "
                        f"login after {len(failures)} authentication "
                        f"failures."
                    ),
                    severity_recommendation="HIGH",
                )
            )

    return alerts


# ---------------------------------------------------------
# DETECTION CONFIGURATION
# ---------------------------------------------------------

def load_detection_config(config_path="config.json"):
    """Load detection settings, with safe defaults."""

    try:
        with open(config_path, "r", encoding="utf-8") as file:
            config = json.load(file)

        return config.get("detection", {})

    except FileNotFoundError:
        return {}


# ---------------------------------------------------------
# RUN ALL DETECTION RULES
# ---------------------------------------------------------

def run_detection(
    events,
    threshold=None,
    window_minutes=None,
    config_path="config.json",
):
    """Run all detection rules using configured thresholds."""

    config = load_detection_config(config_path)

    threshold = (
        threshold
        if threshold is not None
        else config.get("failed_login_threshold", 3)
    )

    window_minutes = (
        window_minutes
        if window_minutes is not None
        else config.get("time_window_minutes", 5)
    )

    spray_min_accounts = config.get(
        "password_spray_min_accounts", 3
    )

    post_auth_window = config.get(
        "post_auth_activity_window_minutes", 10
    )

    alerts = []

    alerts.extend(
        detect_brute_force(
            events, threshold, window_minutes
        )
    )

    alerts.extend(
        detect_success_after_failures(
            events, threshold, window_minutes
        )
    )

    alerts.extend(
        detect_privileged_activity(events)
    )

    alerts.extend(
        detect_password_spraying(
            events,
            min_accounts=spray_min_accounts,
            window_minutes=window_minutes,
        )
    )

    alerts.extend(
        detect_unusual_login_source(events)
    )

    alerts.extend(
        detect_post_auth_privilege_activity(
            events,
            threshold=threshold,
            window_minutes=post_auth_window,
        )
    )

    return alerts