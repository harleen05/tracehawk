RULE_WEIGHTS = {
    "TH-001": 15,
    "TH-002": 50,
    "TH-003": 10,
    "TH-004": 25,
    "TH-005": 10,
    "TH-006": 55,
    "TH-007": 55,
    "TH-008": 30,
    "TH-009": 15,
    "TH-010": 30,
}

# A rule is not scored when a listed rule's evidence already covers all of it.
SUPPRESSED_BY = {
    "TH-001": ("TH-006", "TH-007", "TH-002"),
    "TH-002": ("TH-006", "TH-007"),
    "TH-003": ("TH-006",),
    "TH-004": ("TH-007",),
}

RULE_DESCRIPTIONS = {
    "TH-001": "Repeated authentication failures",
    "TH-002": "Successful login after repeated failures",
    "TH-003": "Privileged or sensitive activity",
    "TH-004": "Possible password spraying",
    "TH-005": "Unusual successful login source",
    "TH-006": "Privilege activity after suspicious authentication",
    "TH-007": "Successful login after password spraying",
    "TH-008": "Successful login after slow password guessing",
    "TH-009": "Possible slow password spraying",
    "TH-010": "Successful login after distributed guessing",
}


def _severity_label(score):
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _calculate_evidence_quality(alerts, incident_events, referenced_event_ids):
    """Score evidence completeness without rewarding overlapping rule count.

    This is an engineering quality indicator, not a probability that an
    incident is malicious or that an account has been compromised.
    """
    incident_event_ids = {
        event.get("event_id")
        for event in incident_events
        if event.get("event_id")
    }

    matched_ids = referenced_event_ids & incident_event_ids
    coverage = (
        len(matched_ids) / len(referenced_event_ids)
        if referenced_event_ids else 0.0
    )

    score = round(50 * coverage)

    # Reward provenance diversity, not the number of overlapping alerts.
    source_names = set()
    for event in incident_events:
        for source_record in event.get("source_records", []):
            source = source_record.get("source")
            if source:
                source_names.add(source)
        if event.get("source"):
            source_names.add(event["source"])

    if len(source_names) >= 2:
        score += 20
    elif len(source_names) == 1:
        score += 10

    # A time-ordered multi-event trail provides more investigative context.
    timestamps = [
        event.get("timestamp")
        for event in incident_events
        if event.get("timestamp") is not None
    ]
    if len(timestamps) >= 2 and len(set(timestamps)) >= 2:
        score += 15

    # Session or network identifiers add context to the evidence.
    if any(
        event.get("session_id") or event.get("source_ip")
        for event in incident_events
    ):
        score += 15

    score = min(score, 100)
    if score >= 80:
        label = "HIGH"
    elif score >= 55:
        label = "MODERATE"
    else:
        label = "LOW"

    return {
        "score": score,
        "label": label,
        "coverage_percent": round(coverage * 100, 2),
        "matched_event_count": len(matched_ids),
        "referenced_event_count": len(referenced_event_ids),
        "source_count": len(source_names),
    }


def calculate_severity(alerts, incident_events):
    """Calculate explainable severity and a separate evidence-quality score.

    Each rule contributes at most once. A rule is not scored again when its
    full evidence is represented by a rule listed in SUPPRESSED_BY.
    """
    alerts = alerts or []
    incident_events = incident_events or []

    rule_ids = {
        alert.get("rule_id")
        for alert in alerts
        if alert.get("rule_id")
    }

    evidence_by_rule = {}
    for alert in alerts:
        evidence_by_rule.setdefault(alert.get("rule_id"), set()).update(
            alert.get("event_ids", [])
        )

    score = 0
    reasons = []
    contributions = []
    suppressed_rules = []
    suppressed_under = {}

    for rule_id in sorted(rule_ids):
        if rule_id not in RULE_WEIGHTS:
            continue

        rule_alerts = [
            alert for alert in alerts
            if alert.get("rule_id") == rule_id
        ]
        rule_event_ids = {
            event_id
            for alert in rule_alerts
            for event_id in alert.get("event_ids", [])
        }

        covering_rule = next(
            (
                other for other in SUPPRESSED_BY.get(rule_id, ())
                if rule_event_ids
                and rule_event_ids <= evidence_by_rule.get(other, set())
            ),
            None,
        )
        if covering_rule:
            suppressed_rules.append(rule_id)
            suppressed_under.setdefault(covering_rule, []).append(rule_id)
            continue

        points = RULE_WEIGHTS[rule_id]
        score += points
        description = RULE_DESCRIPTIONS[rule_id]
        reasons.append(f"{description} detected (+{points} points).")
        contributions.append({
            "rule_id": rule_id,
            "rule_name": description,
            "points": points,
            "alert_count": len(rule_alerts),
        })

    score = min(score, 100)

    referenced_event_ids = {
        event_id
        for alert in alerts
        for event_id in alert.get("event_ids", [])
    }
    evidence_quality = _calculate_evidence_quality(
        alerts,
        incident_events,
        referenced_event_ids,
    )

    for covering_rule, covered in suppressed_under.items():
        reasons.append(
            "Overlapping evidence from "
            + ", ".join(covered)
            + f" was not scored separately because {covering_rule} "
            "already represents those events."
        )

    if not alerts:
        reasons.append("No detection alerts were associated with this incident.")

    if evidence_quality["coverage_percent"] < 100 and referenced_event_ids:
        reasons.append(
            "Some alert event references could not be matched to the incident timeline."
        )

    return {
        "score": score,
        "severity": _severity_label(score),
        "reasons": reasons,
        "rule_contributions": contributions,
        "suppressed_overlapping_rules": suppressed_rules,
        "evidence_quality": evidence_quality["label"],
        "evidence_quality_score": evidence_quality["score"],
        "evidence_coverage": evidence_quality["coverage_percent"],
        "evidence_quality_details": evidence_quality,
    }
