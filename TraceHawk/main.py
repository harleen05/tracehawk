from tracehawk.ingestion.loader import load_logs

from tracehawk.normalization.normalizer import normalize_events

from tracehawk.detection.rules import run_detection

from tracehawk.correlation.engine import correlate_events

from tracehawk.investigation.severity import calculate_severity

from tracehawk.reporting.exporter import export_json, export_csv

from tracehawk.reporting.html_report import generate_html_report

from tracehawk.normalization.reconciler import (
    reconcile_duplicate_events
)

from tracehawk.normalization.reconciler import (
    reconcile_duplicate_events,
)

def deduplicate_alerts(alerts):
    """Remove duplicate alerts using their rule and associated event IDs."""

    unique_alerts = {}

    for alert in alerts:
        key = (
            alert.get("rule_id"),
            tuple(sorted(alert.get("event_ids", [])))
        )

        unique_alerts[key] = alert

    return list(unique_alerts.values())


def build_incidents(events, alerts, investigation_groups):
    """
    Build incidents only when suspicious alerts are present.

    Correlated groups without alerts remain contextual activity,
    not security incidents. Alerts outside a correlated group
    become standalone incidents.
    """

    event_map = {
        event["event_id"]: event
        for event in events
    }

    alerts = deduplicate_alerts(alerts)

    assigned_alerts = set()
    incidents = []

    # 1. Associate alerts with correlated investigation groups.
    for group in investigation_groups:

        group_event_ids = set(group["event_ids"])

        matching_alerts = [
            (index, alert)
            for index, alert in enumerate(alerts)
            if group_event_ids.intersection(
                alert.get("event_ids", [])
            )
        ]

        if not matching_alerts:
            continue

        group_alerts = [
            alert for _, alert in matching_alerts
        ]

        assigned_alerts.update(
            index for index, _ in matching_alerts
        )

        incidents.append({
            "username": group["username"],
            "event_ids": list(group_event_ids),
            "timeline": group["timeline"],
            "start_time": group["start_time"],
            "end_time": group["end_time"],
            "alerts": group_alerts
        })

    # 2. Preserve alerts that do not belong to any correlated group.
    for index, alert in enumerate(alerts):

        if index in assigned_alerts:
            continue

        alert_event_ids = alert.get("event_ids", [])

        alert_events = [
            event_map[event_id]
            for event_id in alert_event_ids
            if event_id in event_map
        ]

        alert_events.sort(
            key=lambda event: event["timestamp"]
        )

        incidents.append({
            "username": (
                alert_events[0]["username"]
                if alert_events
                else "unknown"
            ),
            "event_ids": [
                event["event_id"]
                for event in alert_events
            ],
            "timeline": alert_events,
            "start_time": (
                alert_events[0]["timestamp"]
                if alert_events else None
            ),
            "end_time": (
                alert_events[-1]["timestamp"]
                if alert_events else None
            ),
            "alerts": [alert]
        })

    # 3. Sort incidents chronologically.
    incidents.sort(
        key=lambda incident: (
            incident["start_time"] is None,
            incident["start_time"]
        )
    )

    return incidents


def main():

    print("=" * 55)
    print("             TRACEHAWK SECURITY ENGINE")
    print("=" * 55)

    # 1. Load logs.
    auth_logs = load_logs(
        "data/raw/auth_logs.json"
    )

    system_logs = load_logs(
        "data/raw/system_logs.json"
    )

    print(f"\nLoaded authentication logs: {len(auth_logs)}")
    print(f"Loaded system logs: {len(system_logs)}")

    # 2. Normalise logs.
    raw_events = (
    normalize_events(auth_logs, "authentication")
    + normalize_events(system_logs, "system")
)

    raw_events.sort(
    key=lambda event: event["timestamp"]
)

    events, canonical_events = reconcile_duplicate_events(
    raw_events
)

    print(f"Normalised source records: {len(events)}")
    print(f"Unique canonical events: {len(canonical_events)}")
    print(
    f"Duplicate records identified: "
    f"{len(events) - len(canonical_events)}"
)

    # 3. Detect suspicious activities.
    alerts = run_detection(events)

    print(f"Alerts generated: {len(alerts)}")

    alerts = run_detection(canonical_events)

    investigation_groups = correlate_events(canonical_events)

    incidents = build_incidents(
    canonical_events,
    alerts,
    investigation_groups
)
    export_csv(
    events,
    "data/output/normalised_events.csv"
)

    # 4. Correlate events.
    investigation_groups = correlate_events(events)

    print(
        f"Investigation groups: {len(investigation_groups)}"
    )

    # 5. Build incidents from correlated activity and alerts.
    incidents = build_incidents(
        events,
        alerts,
        investigation_groups
    )

    print(f"Security incidents created: {len(incidents)}")

    # 6. Generate investigation reports.
    reports = []

    for index, incident in enumerate(incidents, start=1):

        severity = calculate_severity(
            incident["alerts"],
            incident["timeline"]
        )

        report = {
            "incident_id": f"INC-{index:04d}",
            "username": incident["username"],
            "start_time": (
                incident["start_time"].isoformat()
                if incident["start_time"] else None
            ),
            "end_time": (
                incident["end_time"].isoformat()
                if incident["end_time"] else None
            ),
            "severity": severity,
            "alerts": incident["alerts"],
            "timeline": [
                {
                    **event,
                    "timestamp": event["timestamp"].isoformat()
                }
                for event in incident["timeline"]
            ]
        }

        reports.append(report)

        print("\n" + "-" * 55)
        print(f"Incident: {report['incident_id']}")
        print(f"User: {report['username']}")
        print(f"Severity: {severity['severity']}")
        print(f"Score: {severity['score']}")
        print(f"Alerts: {len(incident['alerts'])}")
        print(f"Events: {len(incident['timeline'])}")

        for reason in severity["reasons"]:
            print(f"  - {reason}")

    # 7. Export reports.
    export_json(
        reports,
        "data/output/investigation_report.json"
    )

    export_csv(
        events,
        "data/output/normalised_events.csv"
    )

    export_json(
        alerts,
        "data/output/alerts.json"
    )

    generate_html_report(
        reports,
        "data/output/investigation_report.html"
    )

    print("\nReports generated successfully.")
    print("=" * 55)


if __name__ == "__main__":
    main()