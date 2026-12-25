def calculate_severity(alerts, incident_events):

    score = 0
    reasons = []

    rule_ids = {
        alert["rule_id"]
        for alert in alerts
    }

    if "TH-001" in rule_ids:
        score += 20
        reasons.append(
            "Repeated authentication failures detected."
        )

    if "TH-002" in rule_ids:
        score += 35
        reasons.append(
            "Successful authentication followed repeated failures."
        )

    if "TH-003" in rule_ids:
        score += 15
        reasons.append(
            "Sensitive or privileged activity detected."
        )

    session_ids = {
        event["session_id"]
        for event in incident_events
        if event["session_id"]
    }

    if len(session_ids) > 0 and (
        "TH-002" in rule_ids and "TH-003" in rule_ids
    ):
        score += 20
        reasons.append(
            "Suspicious authentication and sensitive activity "
            "appear in the same investigation."
        )

    score = min(score, 100)

    if score >= 75:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "score": score,
        "severity": severity,
        "reasons": reasons
    }