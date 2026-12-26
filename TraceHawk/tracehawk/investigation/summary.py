"""Describe an incident from its evidence and suggest next checks."""

RECOMMENDATIONS = {
    "TH-001": "Check whether the source address is expected for this account "
              "and whether any login from it succeeded.",
    "TH-002": "Confirm with the account owner that the successful login was "
              "theirs. If not, consider resetting the password and ending the session.",
    "TH-003": "Verify that the privileged or sensitive action was authorised.",
    "TH-004": "Review all targeted accounts for successful logins and consider "
              "restricting the source address if it is not a known gateway.",
    "TH-005": "Confirm with the account owner whether the new source address is theirs.",
    "TH-006": "Review everything done in the session after login and check for "
              "privilege or configuration changes.",
    "TH-007": "Treat the account that logged in as possibly exposed: confirm "
              "the login with its owner before trusting the session.",
    "TH-008": "Ask the account owner whether the login and earlier failures "
              "were theirs, for example a device using an old password.",
    "TH-009": "Check whether the source is a known shared gateway, and review "
              "any login from it by the listed accounts.",
    "TH-010": "Confirm the login with the account owner, and check whether "
              "their network changes address often, as mobile networks can.",
}


def _values(events, field):
    return sorted({str(event[field]) for event in events if event.get(field)})


def describe(report):
    """Return summary, affected entities and recommendations for a report."""
    activity = [
        event for event in report["timeline"]
        if event.get("event_id") not in report.get("context_event_ids", [])
    ]
    rules = sorted({alert.get("rule_id") for alert in report["alerts"]})
    entities = {
        "accounts": _values(activity, "username"),
        "source_ips": _values(activity, "source_ip"),
        "sessions": _values(activity, "session_id"),
    }

    summary = (
        f"{len(report['alerts'])} alert(s) from {', '.join(rules)} involving "
        f"account(s) {', '.join(entities['accounts']) or 'unknown'}"
    )
    if entities["source_ips"]:
        summary += f" and source IP(s) {', '.join(entities['source_ips'])}"
    summary += (
        f", between {report.get('start_time')} and {report.get('end_time')}."
    )

    return {
        "summary": summary,
        "affected_entities": entities,
        "recommendations": [
            RECOMMENDATIONS[rule] for rule in rules if rule in RECOMMENDATIONS
        ],
    }
