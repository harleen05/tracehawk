from pathlib import Path

from tracehawk.ingestion.loader import load_logs
from tracehawk.normalization.normalizer import normalize_events
from tracehawk.normalization.reconciler import reconcile_duplicate_events
from tracehawk.detection.rules import run_detection
from tracehawk.correlation.engine import correlate_events
from tracehawk.investigation.severity import calculate_severity
from tracehawk.reporting.exporter import export_json, export_csv
from tracehawk.reporting.html_report import generate_html_report
from config import load_config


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


def build_incidents(events, alerts, investigation_groups):
    """Create incidents only for groups containing alerts.

    Alerts not associated with a correlated group are retained as
    standalone incidents so that detections are never silently dropped.
    """
    event_map = {
        event["event_id"]: event
        for event in events
    }
    alerts = deduplicate_alerts(alerts)

    assigned_alerts = set()
    incidents = []

    for group in investigation_groups:
        group_event_ids = set(group["event_ids"])

        matching_alerts = [
            (index, alert)
            for index, alert in enumerate(alerts)
            if group_event_ids.intersection(alert.get("event_ids", []))
        ]

        if not matching_alerts:
            continue

        group_alerts = [alert for _, alert in matching_alerts]
        assigned_alerts.update(index for index, _ in matching_alerts)
        timeline = sorted(
            group["timeline"],
            key=lambda event: event["timestamp"],
        )

        incidents.append({
            "username": group["username"],
            "event_ids": sorted(group_event_ids),
            "timeline": timeline,
            "start_time": timeline[0]["timestamp"],
            "end_time": timeline[-1]["timestamp"],
            "alerts": group_alerts,
        })

    # Preserve alerts that do not intersect a correlated group.
    for index, alert in enumerate(alerts):
        if index in assigned_alerts:
            continue

        alert_events = [
            event_map[event_id]
            for event_id in alert.get("event_ids", [])
            if event_id in event_map
        ]
        alert_events.sort(key=lambda event: event["timestamp"])

        incidents.append({
            "username": (
                alert_events[0].get("username", "unknown")
                if alert_events else alert.get("username", "unknown")
            ),
            "event_ids": [event["event_id"] for event in alert_events],
            "timeline": alert_events,
            "start_time": alert_events[0]["timestamp"] if alert_events else None,
            "end_time": alert_events[-1]["timestamp"] if alert_events else None,
            "alerts": [alert],
        })

    incidents.sort(
        key=lambda incident: (
            incident["start_time"] is None,
            incident["start_time"],
            incident["username"],
        )
    )
    return incidents


def main():
    print("=" * 55)
    print("             TRACEHAWK SECURITY ENGINE")
    print("=" * 55)

    config = load_config()
    output_dir = Path(
        config.get("reporting", {}).get("output_directory", "data/output")
    )
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load source logs.
    auth_logs = load_logs("data/raw/auth_logs.json")
    system_logs = load_logs("data/raw/system_logs.json")

    print(f"\nLoaded authentication logs: {len(auth_logs)}")
    print(f"Loaded system logs: {len(system_logs)}")

    # 2. Normalise and preserve every source record.
    source_events = (
        normalize_events(auth_logs, "authentication")
        + normalize_events(system_logs, "system")
    )
    source_events.sort(key=lambda event: event["timestamp"])

    # 3. Reconcile likely cross-source duplicates.
    annotated_events, canonical_events = reconcile_duplicate_events(
        source_events
    )
    duplicate_count = len(annotated_events) - len(canonical_events)

    print(f"Normalised source records: {len(annotated_events)}")
    print(f"Unique canonical events: {len(canonical_events)}")
    print(f"Duplicate records identified: {duplicate_count}")

    # 4. Detection and correlation operate on canonical events only.
    alerts = run_detection(canonical_events)
    print(f"Alerts generated: {len(alerts)}")

    correlation_window = config.get("correlation", {}).get(
        "time_window_minutes", 10
    )
    investigation_groups = correlate_events(
        canonical_events,
        time_window_minutes=correlation_window,
    )
    print(f"Investigation groups: {len(investigation_groups)}")

    # 5. Create incidents from alerts and correlated canonical events.
    incidents = build_incidents(
        canonical_events,
        alerts,
        investigation_groups,
    )
    print(f"Security incidents created: {len(incidents)}")

    reports = []
    for index, incident in enumerate(incidents, start=1):
        severity = calculate_severity(
            incident["alerts"],
            incident["timeline"],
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
                    "timestamp": event["timestamp"].isoformat(),
                }
                for event in incident["timeline"]
            ],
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

    # 6. Export both the full source-level audit trail and investigation outputs.
    export_csv(
        annotated_events,
        str(output_dir / "normalised_events.csv"),
    )
    export_json(
        annotated_events,
        str(output_dir / "normalised_events.json"),
    )
    export_json(
        alerts,
        str(output_dir / "alerts.json"),
    )
    export_json(
        reports,
        str(output_dir / "investigation_report.json"),
    )
    generate_html_report(
        reports,
        str(output_dir / "investigation_report.html"),
    )

    print("\nReports generated successfully.")
    print("=" * 55)


if __name__ == "__main__":
    main()
