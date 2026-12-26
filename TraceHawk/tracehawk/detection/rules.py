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


def distinct_attempts(events, tolerance_seconds=2):
    """Return one event per likely real attempt, for threshold counting.

    Records of the same event for the same user and IP, from different log
    sources and within ``tolerance_seconds``, count once. Each source adds at
    most one record to an attempt. This only affects counting: every record
    stays in the evidence, and reconciliation is unchanged.
    """
    tolerance = timedelta(seconds=tolerance_seconds)
    attempts = []

    for event in sorted(events, key=lambda item: item["timestamp"]):
        key = (
            event.get("event_type"),
            event.get("username"),
            event.get("source_ip"),
        )
        sources = set(event.get("duplicate_sources") or [event.get("source")])

        for attempt in reversed(attempts):
            if (
                attempt["key"] == key
                and not attempt["sources"] & sources
                and event["timestamp"] - attempt["first"]["timestamp"]
                <= tolerance
            ):
                attempt["sources"] |= sources
                break
        else:
            attempts.append(
                {"key": key, "sources": sources, "first": event}
            )

    return [attempt["first"] for attempt in attempts]


# ---------------------------------------------------------
# TH-001: BRUTE FORCE DETECTION
# ---------------------------------------------------------

def detect_brute_force(
    events,
    threshold=3,
    window_minutes=5,
    tolerance_seconds=2,
):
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
            lambda window: (
                len(distinct_attempts(window, tolerance_seconds))
                >= threshold
            ),
        ):

            alerts.append(
                make_alert(
                    rule_id="TH-001",
                    rule_name="Repeated authentication failures",
                    username=username,
                    source_ip=ip,
                    evidence_events=burst,
                    reason=(
                        f"{len(distinct_attempts(burst, tolerance_seconds))} "
                        f"failed login attempts in one burst "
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
    tolerance_seconds=2,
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

        attempts = len(distinct_attempts(failures, tolerance_seconds))

        if attempts >= threshold:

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
                        f"{attempts} failures."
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
    tolerance_seconds=2,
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

        attempts = len(distinct_attempts(failures, tolerance_seconds))

        if attempts < threshold:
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
                        f"login after {attempts} authentication "
                        f"failures."
                    ),
                    severity_recommendation="HIGH",
                )
            )

    return alerts


# ---------------------------------------------------------
# TH-007: SUCCESSFUL LOGIN AFTER PASSWORD SPRAYING
# ---------------------------------------------------------

def detect_success_after_spray(
    events,
    min_accounts=3,
    window_minutes=5,
    max_success_ratio=0.5,
):
    """
    Detect a successful login from an IP address that is password spraying.

    A success counts from the start of the spray burst until
    ``window_minutes`` after its last failure, including an account with no
    failure (the first guess was right). If more than ``max_success_ratio``
    of the accounts seen succeed, the address looks like a shared gateway
    where users mistyped, and no alert is raised.
    """
    window = timedelta(minutes=window_minutes)
    by_id = {event["event_id"]: event for event in events}
    alerts = []

    for spray in detect_password_spraying(
        events, min_accounts, window_minutes
    ):
        failures = [by_id[event_id] for event_id in spray["event_ids"]]
        start = failures[0]["timestamp"]
        end = failures[-1]["timestamp"] + window

        first_success = {}
        for event in sorted(events, key=lambda item: item["timestamp"]):
            if (
                event["event_type"] == "login_success"
                and event.get("source_ip") == spray["source_ip"]
                and start <= event["timestamp"] <= end
            ):
                first_success.setdefault(event["username"], event)

        accounts = {event["username"] for event in failures}
        accounts |= set(first_success)

        if len(first_success) > max_success_ratio * len(accounts):
            continue

        for username, success in first_success.items():
            alerts.append(
                make_alert(
                    rule_id="TH-007",
                    rule_name="Successful login after password spraying",
                    username=username,
                    source_ip=spray["source_ip"],
                    evidence_events=failures + [success],
                    reason=(
                        f"{username} logged in from an address that failed "
                        f"against multiple accounts "
                        f"({len(first_success)} of {len(accounts)} accounts "
                        f"succeeded)."
                    ),
                    severity_recommendation="HIGH",
                )
            )

    return alerts


# ---------------------------------------------------------
# TH-008: SLOW PASSWORD GUESSING FOLLOWED BY SUCCESS
# ---------------------------------------------------------

def detect_slow_guessing(
    events,
    threshold=5,
    window_minutes=60,
    fast_threshold=3,
    fast_window_minutes=5,
    tolerance_seconds=2,
):
    """
    Detect many spread-out failures for one account from one IP,
    followed by the first observed success from that IP.

    Only the first success per account and IP is examined, so an address
    the account has used before does not alert. Failures without a success
    do not alert. Fast bursts are left to TH-002.
    """
    records = {}
    for event in sorted(events, key=lambda item: item["timestamp"]):
        if (
            event["event_type"] in ("login_failed", "login_success")
            and event.get("username")
            and event.get("source_ip")
        ):
            key = (event["username"], event["source_ip"])
            records.setdefault(key, []).append(event)

    alerts = []

    for (username, ip), history in records.items():
        success = next(
            (e for e in history if e["event_type"] == "login_success"), None
        )
        if success is None:
            continue

        def failures_within(minutes):
            return [
                e for e in history
                if e["event_type"] == "login_failed"
                and timedelta(0)
                <= success["timestamp"] - e["timestamp"]
                <= timedelta(minutes=minutes)
            ]

        failures = failures_within(window_minutes)
        attempts = len(distinct_attempts(failures, tolerance_seconds))
        fast_attempts = len(distinct_attempts(
            failures_within(fast_window_minutes), tolerance_seconds
        ))

        if attempts < threshold or fast_attempts >= fast_threshold:
            continue

        alerts.append(
            make_alert(
                rule_id="TH-008",
                rule_name="Successful login after slow password guessing",
                username=username,
                source_ip=ip,
                evidence_events=failures + [success],
                reason=(
                    f"First observed success from this address followed "
                    f"{attempts} failed attempts (threshold: {threshold} "
                    f"within {window_minutes} minutes)."
                ),
                severity_recommendation="MEDIUM",
            )
        )

    return alerts


# ---------------------------------------------------------
# TH-009: SLOW PASSWORD SPRAYING
# ---------------------------------------------------------

def detect_slow_spraying(
    events,
    min_accounts=4,
    window_minutes=60,
    fast_min_accounts=3,
    fast_window_minutes=5,
    max_success_ratio=0.5,
):
    """
    Detect spread-out failures against many accounts from one IP.

    Bursts that TH-004 already reports are skipped. If more than
    ``max_success_ratio`` of the accounts seen succeed, the address looks
    like a shared gateway and no alert is raised. No success is required.
    """
    by_id = {event["event_id"]: event for event in events}
    fast_ids = {
        event_id
        for alert in detect_password_spraying(
            events, fast_min_accounts, fast_window_minutes
        )
        for event_id in alert["event_ids"]
    }
    alerts = []

    for spray in detect_password_spraying(events, min_accounts, window_minutes):
        if fast_ids.intersection(spray["event_ids"]):
            continue

        failures = [by_id[event_id] for event_id in spray["event_ids"]]
        start = failures[0]["timestamp"]
        end = failures[-1]["timestamp"] + timedelta(minutes=fast_window_minutes)

        first_success = {}
        for event in sorted(events, key=lambda item: item["timestamp"]):
            if (
                event["event_type"] == "login_success"
                and event.get("source_ip") == spray["source_ip"]
                and start <= event["timestamp"] <= end
            ):
                first_success.setdefault(event["username"], event)

        accounts = {event["username"] for event in failures}
        accounts |= set(first_success)

        if len(first_success) > max_success_ratio * len(accounts):
            continue

        alerts.append(
            make_alert(
                rule_id="TH-009",
                rule_name="Possible slow password spraying",
                username="multiple",
                source_ip=spray["source_ip"],
                evidence_events=failures + list(first_success.values()),
                reason=(
                    f"Failed logins against {len({e['username'] for e in failures})} "
                    f"accounts from one IP, spread over time (threshold: "
                    f"{min_accounts} within {window_minutes} minutes). "
                    f"Accounts that then logged in from it: "
                    f"{', '.join(sorted(first_success)) or 'none'}."
                ),
                severity_recommendation="LOW",
            )
        )

    return alerts


# ---------------------------------------------------------
# TH-010: DISTRIBUTED PASSWORD GUESSING FOLLOWED BY SUCCESS
# ---------------------------------------------------------

def detect_distributed_guessing(events, min_ips=4, window_minutes=15):
    """
    Detect failures for one account from several IPs, followed by the
    first observed success from an address for that account.

    A success from an address the account has used before does not alert,
    and neither do failures without a success. A failure without a source
    IP is not counted.
    """
    window = timedelta(minutes=window_minutes)
    failures = {}
    seen = set()
    alerts = []

    # At equal timestamps, failures are processed before successes.
    for event in sorted(
        events,
        key=lambda item: (
            item["timestamp"], item["event_type"] == "login_success"
        ),
    ):
        username = event.get("username")
        ip = event.get("source_ip")
        if not username or not ip:
            continue

        if event["event_type"] == "login_failed":
            failures.setdefault(username, []).append(event)

        elif event["event_type"] == "login_success":
            if (username, ip) in seen:
                continue
            seen.add((username, ip))

            recent = [
                failure for failure in failures.get(username, [])
                if event["timestamp"] - failure["timestamp"] <= window
            ]
            addresses = {failure["source_ip"] for failure in recent}
            if len(addresses) < min_ips:
                continue

            alerts.append(
                make_alert(
                    rule_id="TH-010",
                    rule_name="Successful login after distributed guessing",
                    username=username,
                    source_ip=ip,
                    evidence_events=recent + [event],
                    reason=(
                        f"First observed success from this address followed "
                        f"failures from {len(addresses)} addresses "
                        f"(threshold: {min_ips} within "
                        f"{window_minutes} minutes)."
                    ),
                    severity_recommendation="MEDIUM",
                )
            )

    return alerts


# ---------------------------------------------------------
# DETECTION CONFIGURATION
# ---------------------------------------------------------

def load_detection_config(config_path="config.json"):
    """Load detection settings, with safe defaults."""

    try:
        with open(config_path, "r", encoding="utf-8-sig") as file:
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

    tolerance = config.get("duplicate_count_tolerance_seconds", 2)

    alerts = []

    alerts.extend(
        detect_brute_force(
            events, threshold, window_minutes, tolerance
        )
    )

    alerts.extend(
        detect_success_after_failures(
            events, threshold, window_minutes, tolerance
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
            tolerance_seconds=tolerance,
        )
    )

    alerts.extend(
        detect_success_after_spray(
            events,
            min_accounts=spray_min_accounts,
            window_minutes=window_minutes,
            max_success_ratio=config.get("spray_max_success_ratio", 0.5),
        )
    )

    alerts.extend(
        detect_slow_guessing(
            events,
            threshold=config.get("slow_guess_threshold", 5),
            window_minutes=config.get("slow_guess_window_minutes", 60),
            fast_threshold=threshold,
            fast_window_minutes=window_minutes,
            tolerance_seconds=tolerance,
        )
    )

    alerts.extend(
        detect_distributed_guessing(
            events,
            min_ips=config.get("distributed_min_ips", 4),
            window_minutes=config.get("distributed_window_minutes", 15),
        )
    )

    alerts.extend(
        detect_slow_spraying(
            events,
            min_accounts=config.get("slow_spray_min_accounts", 4),
            window_minutes=config.get("slow_spray_window_minutes", 60),
            fast_min_accounts=spray_min_accounts,
            fast_window_minutes=window_minutes,
            max_success_ratio=config.get("spray_max_success_ratio", 0.5),
        )
    )

    return alerts
