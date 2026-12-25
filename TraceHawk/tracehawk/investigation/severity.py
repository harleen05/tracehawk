RULE_WEIGHTS = {
    "TH-001": 15,
    "TH-002": 20,
    "TH-003": 10,
    "TH-004": 25,
    "TH-005": 10,
    "TH-006": 55,
}


RULE_DESCRIPTIONS = {
    "TH-001": "Repeated authentication failures",
    "TH-002": "Successful login after repeated failures",
    "TH-003": "Privileged or sensitive activity",
    "TH-004": "Possible password spraying",
    "TH-005": "Unusual successful login source",
    "TH-006": "Privilege activity after suspicious authentication",
}


def calculate_severity(alerts, incident_events):
    """
    Calculate an explainable incident severity score.

    Overlapping lower-level alerts are not scored separately when
    their complete event evidence is already represented by TH-006.

    Confidence measures evidence completeness, not compromise probability.
    """

    alerts = alerts or []
    incident_events = incident_events or []

    # 1. Collect event and rule identifiers.
    incident_event_map = {
        event["event_id"]: event
        for event in incident_events
        if event.get("event_id")
    }

    incident_event_ids = set(incident_event_map)

    rule_ids = {
        alert.get("rule_id")
        for alert in alerts
        if alert.get("rule_id")
    }

    # 2. Find the evidence covered by the composite TH-006 rule.
    composite_evidence_ids = set()

    for alert in alerts:
        if alert.get("rule_id") == "TH-006":
            composite_evidence_ids.update(
                alert.get("event_ids", [])
            )

    # 3. Score each rule at most once.
    score = 0
    reasons = []
    contributions = []
    suppressed_rules = []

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

        # Suppress lower-level contributions only when all their
        # evidence is already represented by TH-006.
        if (
            rule_id in {"TH-001", "TH-002", "TH-003"}
            and composite_evidence_ids
            and rule_event_ids
            and rule_event_ids.issubset(composite_evidence_ids)
        ):
            suppressed_rules.append(rule_id)
            continue

        points = RULE_WEIGHTS[rule_id]
        score += points

        description = RULE_DESCRIPTIONS[rule_id]

        reasons.append(
            f"{description} detected (+{points} points)."
        )

        contributions.append({
            "rule_id": rule_id,
            "rule_name": description,
            "points": points,
            "alert_count": len(rule_alerts),
        })

    score = min(score, 100)

    # 4. Determine severity.
    if score >= 75:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    # 5. Calculate evidence completeness.
    referenced_event_ids = {
        event_id
        for alert in alerts
        for event_id in alert.get("event_ids", [])
    }

    matched_event_ids = (
        referenced_event_ids & incident_event_ids
    )

    if referenced_event_ids:
        coverage = (
            len(matched_event_ids)
            / len(referenced_event_ids)
        )
    else:
        coverage = 0

    confidence_score = 0

    # Evidence references resolve to incident events.
    confidence_score += round(50 * coverage)

    # Multiple independent detection rules support the investigation.
    if len(rule_ids) >= 2:
        confidence_score += 15

    # Multiple events provide a more substantial evidence trail.
    if len(matched_event_ids) >= 3:
        confidence_score += 15

    # Available source or session identifiers provide context.
    has_context = any(
        event.get("session_id") or event.get("source_ip")
        for event in incident_events
    )

    if has_context:
        confidence_score += 20

    confidence_score = min(confidence_score, 100)

    if confidence_score >= 80:
        confidence = "HIGH"
    elif confidence_score >= 55:
        confidence = "MODERATE"
    else:
        confidence = "LOW"

    # 6. Add explanations.
    if suppressed_rules:
        reasons.append(
            "Overlapping evidence from "
            + ", ".join(suppressed_rules)
            + " was not scored separately because TH-006 "
              "already represents those events."
        )

    if not alerts:
        reasons.append(
            "No detection alerts were associated with this incident."
        )

    if referenced_event_ids and coverage < 1:
        reasons.append(
            "Some alert event references could not be matched "
            "to the incident timeline."
        )

    return {
        "score": score,
        "severity": severity,
        "reasons": reasons,
        "confidence_score": confidence_score,
        "confidence": confidence,
        "evidence_coverage": round(coverage * 100, 2),
        "rule_contributions": contributions,
        "suppressed_overlapping_rules": suppressed_rules,
    }