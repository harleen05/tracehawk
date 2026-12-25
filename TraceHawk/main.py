import logging
import sys
from contextlib import contextmanager
from pathlib import Path

from tracehawk.ingestion.loader import load_logs
from tracehawk.normalization.normalizer import normalize_events
from tracehawk.normalization.reconciler import reconcile_duplicate_events
from tracehawk.detection.rules import run_detection
from tracehawk.correlation.engine import correlate_events
from tracehawk.investigation.cases import (
    apply_status, evidence_fingerprints, incident_key, load_store,
)
from tracehawk.investigation.incidents import build_incidents
from tracehawk.investigation.summary import describe
from tracehawk.investigation.severity import calculate_severity
from tracehawk.reporting.exporter import export_json, export_csv
from tracehawk.reporting.html_report import generate_html_report
from config import load_config

BASE_DIR = Path(__file__).resolve().parent
logger = logging.getLogger("tracehawk")


@contextmanager
def run_log(path):
    """Write this run's log messages to a file, then release the file."""
    handler = logging.FileHandler(path, mode="w", encoding="utf-8")
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    )
    previous_level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        yield
    except Exception:
        logger.exception("Run failed")
        raise
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)
        handler.close()


def main(base_dir=BASE_DIR):
    """Run the pipeline. Relative paths are resolved against base_dir."""
    base_dir = Path(base_dir)
    config_path = base_dir / "config.json"
    config = load_config(config_path)
    output_dir = base_dir / config.get("reporting", {}).get(
        "output_directory", "data/output"
    )
    output_dir.mkdir(parents=True, exist_ok=True)

    with run_log(output_dir / "tracehawk.log"):
        _run_pipeline(base_dir, config, config_path, output_dir)


def _run_pipeline(base_dir, config, config_path, output_dir):
    print("=" * 55)
    print("             TRACEHAWK SECURITY ENGINE")
    print("=" * 55)

    logger.info("Run started with configuration %s", config)

    # 1. Load source logs.
    raw_dir = base_dir / "data" / "raw"
    auth_logs = load_logs(
        raw_dir / "auth_logs.json", allow_invalid_records=True
    )
    system_logs = load_logs(
        raw_dir / "system_logs.json", allow_invalid_records=True
    )

    print(f"\nLoaded authentication logs: {len(auth_logs)}")
    print(f"Loaded system logs: {len(system_logs)}")

    # 2. Normalise and preserve every source record.
    rejected = []
    source_events = (
        normalize_events(auth_logs, "authentication", rejected)
        + normalize_events(system_logs, "system", rejected)
    )
    for item in rejected:
        logger.warning(
            "Rejected %s: %r", item["source_record_id"], item["reason"]
        )
    if rejected:
        print(
            f"Rejected invalid records: {len(rejected)} "
            "(see rejected_records.json)"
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
    alerts = run_detection(canonical_events, config_path=config_path)
    print(f"Alerts generated: {len(alerts)}")

    investigation_groups = correlate_events(
        canonical_events,
        **config.get("correlation", {}),
    )
    print(f"Investigation groups: {len(investigation_groups)}")

    # 5. Create incidents from alerts and correlated canonical events.
    incidents = build_incidents(
        canonical_events,
        alerts,
        investigation_groups,
    )
    print(f"Security incidents created: {len(incidents)}")

    cases = load_store(base_dir / "data" / "case_status.json")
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
            "correlation_links": incident["correlation_links"],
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
        fingerprints = evidence_fingerprints(
            report["timeline"], report["context_event_ids"]
        )
        report["incident_key"] = incident_key(fingerprints)
        report["evidence_fingerprints"] = fingerprints
        report.update(describe(report))
        apply_status(report, cases)
        reports.append(report)

        print("\n" + "-" * 55)
        print(f"Incident: {report['incident_id']}")
        print(f"Key: {report['incident_key']}")
        print(f"Status: {report['status']}")
        if report["needs_review"]:
            print("Needs review: overlaps an earlier case that has changed.")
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
        rejected_count=len(rejected),
    )
    export_json(rejected, str(output_dir / "rejected_records.json"))
    logger.info(
        "Run finished: %d source records, %d rejected, %d alerts, %d incidents",
        len(annotated_events), len(rejected), len(alerts), len(reports),
    )

    print("\nReports generated successfully.")
    print("=" * 55)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
