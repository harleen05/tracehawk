from tracehawk.ingestion.loader import load_logs
from tracehawk.normalization.normalizer import normalize_events
from tracehawk.normalization.reconciler import reconcile_duplicate_events
from tracehawk.detection.rules import run_detection
from tracehawk.correlation.engine import correlate_events
from main import build_incidents


def load_sample_pipeline():
    auth_logs = load_logs("data/raw/auth_logs.json")
    system_logs = load_logs("data/raw/system_logs.json")

    source_events = (
        normalize_events(auth_logs, "authentication")
        + normalize_events(system_logs, "system")
    )
    annotated_events, canonical_events = reconcile_duplicate_events(
        source_events
    )
    alerts = run_detection(canonical_events)
    groups = correlate_events(canonical_events)
    incidents = build_incidents(canonical_events, alerts, groups)

    return annotated_events, canonical_events, alerts, groups, incidents


def test_sample_pipeline_reconciles_one_cross_source_duplicate():
    annotated, canonical, _, _, _ = load_sample_pipeline()

    assert len(annotated) == 9
    assert len(canonical) == 8
    assert len(annotated) - len(canonical) == 1


def test_sample_pipeline_detects_on_canonical_events_only():
    _, canonical, alerts, _, _ = load_sample_pipeline()

    assert len(alerts) == 5
    canonical_ids = {event["event_id"] for event in canonical}
    assert all(
        set(alert["event_ids"]).issubset(canonical_ids)
        for alert in alerts
    )


def test_sample_pipeline_creates_one_alice_incident_with_six_events():
    _, _, _, groups, incidents = load_sample_pipeline()

    assert len(groups) == 2
    assert len(incidents) == 1
    assert incidents[0]["username"] == "alice"
    assert len(incidents[0]["timeline"]) == 6
