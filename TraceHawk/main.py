from pathlib import Path

from tracehawk.ingestion.loader import load_logs
from tracehawk.normalization.normalizer import normalize_events
from tracehawk.normalization.reconciler import reconcile_duplicate_events
from tracehawk.detection.rules import run_detection
from tracehawk.correlation.engine import correlate_events
from tracehawk.investigation.incidents import build_incidents
from tracehawk.investigation.severity import calculate_severity
from tracehawk.reporting.exporter import export_json, export_csv
from tracehawk.reporting.html_report import generate_html_report
from config import load_config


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
            "affected_users": incident["affected_users"],
            "context_event_ids": incident["context_event_ids"],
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
