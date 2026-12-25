from tracehawk.ingestion.loader import load_logs

from tracehawk.normalization.normalizer import (
    normalize_events
)

from tracehawk.detection.rules import run_detection

from tracehawk.correlation.engine import correlate_events

from tracehawk.investigation.severity import (
    calculate_severity
)

from tracehawk.reporting.exporter import (
    export_json,
    export_csv
)

from tracehawk.reporting.html_report import (
    generate_html_report
)


def main():

    print("=" * 55)
    print("             TRACEHAWK SECURITY ENGINE")
    print("=" * 55)

    # 1. Load logs
    auth_logs = load_logs(
        "data/raw/auth_logs.json"
    )

    system_logs = load_logs(
        "data/raw/system_logs.json"
    )

    print(f"\nLoaded authentication logs: {len(auth_logs)}")
    print(f"Loaded system logs: {len(system_logs)}")

    # 2. Normalise logs
    events = (
        normalize_events(auth_logs, "authentication")
        + normalize_events(system_logs, "system")
    )

    events.sort(key=lambda e: e["timestamp"])

    print(f"Normalised events: {len(events)}")

    # 3. Detect suspicious activities
    alerts = run_detection(events)

    print(f"Alerts generated: {len(alerts)}")

    # 4. Correlate events
    incidents = correlate_events(events)

    print(f"Investigation groups: {len(incidents)}")

    # 5. Generate investigation reports
    reports = []

    for index, incident in enumerate(incidents, start=1):

        incident_alerts = [
            alert for alert in alerts
            if any(
                event_id in incident["event_ids"]
                for event_id in alert["event_ids"]
            )
        ]

        severity = calculate_severity(
            incident_alerts,
            incident["timeline"]
        )

        report = {
            "incident_id": f"INC-{index:04d}",
            "username": incident["username"],
            "start_time": incident["start_time"].isoformat(),
            "end_time": incident["end_time"].isoformat(),
            "severity": severity,
            "alerts": incident_alerts,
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

        for reason in severity["reasons"]:
            print(f"  - {reason}")

    # 6. Export results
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

    print("\nReports generated successfully.")
    print("=" * 55)

    generate_html_report(
    reports,
    "data/output/investigation_report.html"
)


if __name__ == "__main__":
    main()