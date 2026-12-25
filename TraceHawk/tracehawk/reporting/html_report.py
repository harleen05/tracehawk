from pathlib import Path
from html import escape


def safe(value):
    """Escape a value for safe insertion into HTML text."""
    return escape(str(value if value is not None else "N/A"))


def _source_record_ids(records):
    return ", ".join(
        str(record.get("source_record_id") or record.get("event_id") or "N/A")
        for record in records
    ) or "N/A"


def _source_names(event):
    sources = event.get("duplicate_sources") or []
    if not sources and event.get("source"):
        sources = [event["source"]]
    return ", ".join(sorted(set(sources))) or "N/A"


FILTER_BAR = """
<div class="filters" id="filters" hidden>
    <label>Search <input type="search" id="search" placeholder="User, IP, event ID"></label>
    <label>Severity <select id="severity"><option value="">All</option>
        <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select></label>
    <label>Status <select id="status"><option value="">All</option>
        <option>NEW</option><option>INVESTIGATING</option><option>CONTAINED</option><option>RESOLVED</option></select></label>
    <span id="shown" role="status"></span>
</div>
"""

# Static script: no report data is placed inside it.
FILTER_SCRIPT = """
<script>
(function () {
    var bar = document.getElementById("filters");
    var cards = document.querySelectorAll("section.incident");
    var search = document.getElementById("search");
    var severity = document.getElementById("severity");
    var status = document.getElementById("status");
    function apply() {
        var text = search.value.trim().toLowerCase();
        var count = 0;
        cards.forEach(function (card) {
            var match = (!severity.value || card.dataset.severity === severity.value)
                && (!status.value || card.dataset.status === status.value)
                && (!text || card.textContent.toLowerCase().indexOf(text) !== -1);
            card.hidden = !match;
            if (match) { count += 1; }
        });
        document.getElementById("shown").textContent =
            "Showing " + count + " of " + cards.length + " incidents";
    }
    [search, severity, status].forEach(function (control) {
        control.addEventListener("input", apply);
    });
    bar.hidden = false;
    apply();
}());
</script>
"""


def _case_sections(report):
    """Status, summary, affected entities and next checks."""
    if "incident_key" not in report:
        return []

    html = [
        f"<p><strong>Status:</strong> {safe(report.get('status'))} "
        f'<span class="muted">Incident key {safe(report.get("incident_key"))}</span></p>'
    ]
    for old in report.get("needs_review") or []:
        html.append(
            '<p class="severity high">Needs review: this incident overlaps '
            f"{safe(old.get('incident_key'))}, marked {safe(old.get('status'))}. "
            "Its evidence has changed, so that status was not carried over.</p>"
        )

    html.append(f"<p>{safe(report.get('summary'))}</p>")
    for label, values in (report.get("affected_entities") or {}).items():
        html.append(
            f"<p><strong>{safe(label.replace('_', ' ').capitalize().replace('ips', 'IPs'))}:</strong> "
            f"{safe(', '.join(values) or 'none recorded')}</p>"
        )

    html.append('<div class="section"><h3>Suggested next checks</h3><ul>')
    html.extend(
        f"<li>{safe(item)}</li>" for item in report.get("recommendations", [])
    )
    html.append("</ul></div>")

    if report.get("status_history"):
        html.append('<div class="section"><h3>Status history</h3><ul>')
        html.extend(
            f"<li>{safe(entry.get('at'))}: {safe(entry.get('status'))}. "
            f"{safe(entry.get('note') or 'No note.')}</li>"
            for entry in report["status_history"]
        )
        html.append("</ul></div>")

    return html


def generate_html_report(reports, output_path, rejected_count=0):
    """Generate an HTML investigation report with alert evidence and provenance."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    html = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="UTF-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
        "<title>TraceHawk Investigation Report</title>",
        """
        <style>
            * { box-sizing: border-box; }
            body {
                margin: 0; padding: 30px; font-family: Arial, sans-serif;
                background: #f3f4f6; color: #1f2937; line-height: 1.6;
            }
            .container { max-width: 1200px; margin: auto; }
            header {
                background: #111827; color: white; padding: 28px;
                border-radius: 12px; margin-bottom: 25px;
            }
            header h1 { margin: 0; }
            .incident {
                background: white; padding: 25px; margin-bottom: 25px;
                border-radius: 12px; box-shadow: 0 2px 8px rgba(0,0,0,.06);
            }
            .summary { display: flex; flex-wrap: wrap; gap: 15px; margin: 20px 0; }
            .metric {
                flex: 1; min-width: 155px; padding: 15px;
                background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px;
            }
            .metric strong { display: block; font-size: 22px; }
            .section { margin-top: 28px; }
            .section h3 { border-bottom: 1px solid #e5e7eb; padding-bottom: 8px; }
            .severity { font-weight: bold; }
            .critical { color: #b91c1c; }
            .high { color: #c2410c; }
            .medium { color: #a16207; }
            .low { color: #15803d; }
            .alert {
                background: #f9fafb; border: 1px solid #e5e7eb;
                border-left: 4px solid #64748b; border-radius: 7px;
                padding: 15px; margin: 12px 0;
            }
            .alert h4 { margin: 0 0 8px; }
            .table-wrap { width: 100%; overflow-x: auto; }
            table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 14px; }
            th, td {
                border: 1px solid #e5e7eb; padding: 10px; text-align: left;
                overflow-wrap: anywhere; vertical-align: top;
            }
            th { background: #f3f4f6; }
            .reason { margin: 8px 0; }
            .muted { color: #6b7280; font-size: 13px; }
            .filters { display: flex; flex-wrap: wrap; gap: 16px; align-items: center; margin-bottom: 25px; }
            .filters[hidden], section[hidden] { display: none; }
            .filters input, .filters select { font: inherit; padding: 6px 10px; }
            footer { text-align: center; color: #6b7280; margin-top: 30px; font-size: 13px; }
        </style>
        """,
        "</head>",
        "<body>",
        '<div class="container">',
        """
        <header>
            <h1>TraceHawk Security Investigation</h1>
            <p>Security event correlation, evidence and provenance report</p>
        </header>
        """,
    ]

    if rejected_count:
        html.append(
            '<div class="incident"><p class="severity high">'
            f"{safe(rejected_count)} invalid log record(s) were excluded from "
            "this analysis. See rejected_records.json.</p></div>"
        )

    if not reports:
        html.append(
            '<div class="incident"><h2>No security incidents identified</h2>'
            '<p>No alerts met the current incident-creation criteria.</p></div>'
        )

    if reports:
        html.append(FILTER_BAR)

    for report in reports:
        severity_data = report.get("severity", {})
        severity = severity_data.get("severity", "UNKNOWN")
        alerts = report.get("alerts", [])
        timeline = report.get("timeline", [])
        quality = severity_data.get("evidence_quality", "NOT AVAILABLE")
        quality_score = severity_data.get("evidence_quality_score", "N/A")

        html.append(
            f'<section class="incident" data-severity="{safe(severity)}" '
            f'data-status="{safe(report.get("status", "NEW"))}">'
        )
        html.append(f"<h2>{safe(report.get('incident_id'))}</h2>")
        html.append(f"<p><strong>User:</strong> {safe(report.get('username'))}</p>")
        affected_users = report.get("affected_users") or []
        if len(affected_users) > 1:
            html.append(
                "<p><strong>Affected accounts:</strong> "
                f"{safe(', '.join(affected_users))}</p>"
            )
        context_ids = report.get("context_event_ids") or []
        if context_ids:
            html.append(
                "<p><strong>Historical context events (not counted in start/end):</strong> "
                f"{safe(', '.join(context_ids))}</p>"
            )
        html.append(
            f'<p class="severity {safe(severity.lower())}">'
            f"Severity: {safe(severity)}</p>"
        )

        html.extend(_case_sections(report))

        html.append('<div class="summary">')
        metrics = [
            ("Severity score", severity_data.get("score", "N/A")),
            ("Evidence quality", quality),
            ("Evidence quality score", quality_score),
            ("Evidence coverage", f"{severity_data.get('evidence_coverage', 'N/A')}%"),
            ("Detection alerts", len(alerts)),
            ("Canonical timeline events", len(timeline)),
        ]
        for label, value in metrics:
            html.append(
                '<div class="metric">'
                f"<span>{safe(label)}</span><strong>{safe(value)}</strong>"
                "</div>"
            )
        html.append("</div>")

        html.append(
            f"<p><strong>Start:</strong> {safe(report.get('start_time'))}</p>"
            f"<p><strong>End:</strong> {safe(report.get('end_time'))}</p>"
        )

        # Severity contributions.
        html.append('<div class="section"><h3>Severity breakdown</h3>')
        contributions = severity_data.get("rule_contributions", [])
        if contributions:
            html.append('<div class="table-wrap"><table><tr><th>Rule ID</th><th>Detection</th><th>Alerts</th><th>Points</th></tr>')
            for item in contributions:
                html.append(
                    "<tr>"
                    f"<td>{safe(item.get('rule_id'))}</td>"
                    f"<td>{safe(item.get('rule_name'))}</td>"
                    f"<td>{safe(item.get('alert_count'))}</td>"
                    f"<td>{safe(item.get('points'))}</td>"
                    "</tr>"
                )
            html.append("</table></div>")
        else:
            html.append("<p>No rule contribution details available.</p>")

        details = severity_data.get("evidence_quality_details", {})
        html.append(
            f"<p><strong>Matched event references:</strong> "
            f"{safe(details.get('matched_event_count', 'N/A'))} / "
            f"{safe(details.get('referenced_event_count', 'N/A'))}</p>"
            f"<p><strong>Distinct log sources:</strong> "
            f"{safe(details.get('source_count', 'N/A'))}</p>"
        )

        suppressed = severity_data.get("suppressed_overlapping_rules", [])
        if suppressed:
            html.append(
                "<p><strong>Overlapping rules not scored separately:</strong> "
                f"{safe(', '.join(suppressed))}</p>"
            )
        html.append(
            '<p class="muted">Evidence quality describes evidence completeness and context. '
            'It is not a probability of compromise.</p>'
        )
        html.append("</div>")

        # Investigation reasoning.
        html.append('<div class="section"><h3>Investigation reasoning</h3>')
        for reason in severity_data.get("reasons", []):
            html.append(f'<p class="reason">• {safe(reason)}</p>')
        html.append("</div>")

        # Alert evidence and provenance.
        html.append('<div class="section"><h3>Detection alerts and supporting evidence</h3>')
        if not alerts:
            html.append("<p>No alerts associated with this incident.</p>")

        for alert in alerts:
            html.append('<div class="alert">')
            html.append(
                f"<h4>{safe(alert.get('rule_id'))} — {safe(alert.get('rule_name'))}</h4>"
                f"<p>{safe(alert.get('reason'))}</p>"
                f"<p><strong>Recommended severity:</strong> "
                f"{safe(alert.get('severity_recommendation', 'N/A'))}</p>"
                f"<p><strong>Source IP:</strong> {safe(alert.get('source_ip'))}</p>"
            )

            evidence = alert.get("evidence", [])
            if evidence:
                html.append('<div class="table-wrap"><table><tr>')
                for heading in (
                    "Event ID", "Timestamp", "Event type", "Username",
                    "Source IP", "Log source(s)", "Source record ID(s)",
                ):
                    html.append(f"<th>{heading}</th>")
                html.append("</tr>")

                for item in evidence:
                    source_records = item.get("source_records", [])
                    html.append(
                        "<tr>"
                        f"<td>{safe(item.get('event_id'))}</td>"
                        f"<td>{safe(item.get('timestamp'))}</td>"
                        f"<td>{safe(item.get('event_type'))}</td>"
                        f"<td>{safe(item.get('username'))}</td>"
                        f"<td>{safe(item.get('source_ip'))}</td>"
                        f"<td>{safe(_source_names(item))}</td>"
                        f"<td>{safe(_source_record_ids(source_records) if source_records else item.get('source_record_id'))}</td>"
                        "</tr>"
                    )
                html.append("</table></div>")
            else:
                html.append('<p class="muted">No detailed evidence records attached.</p>')
            html.append("</div>")
        html.append("</div>")

        links = report.get("correlation_links") or []
        if links:
            html.append('<div class="section"><h3>Why events were grouped</h3>')
            html.append(
                '<div class="table-wrap"><table><tr><th>Event</th>'
                "<th>Linked to</th><th>Seconds apart</th><th>Reason</th></tr>"
            )
            for link in links:
                html.append(
                    "<tr>"
                    f"<td>{safe(link.get('first_event_id'))}</td>"
                    f"<td>{safe(link.get('second_event_id'))}</td>"
                    f"<td>{safe(link.get('seconds_apart'))}</td>"
                    f"<td>{safe(link.get('reason'))}</td>"
                    "</tr>"
                )
            html.append("</table></div></div>")

        # Canonical timeline, with source provenance.
        html.append('<div class="section"><h3>Canonical investigation timeline and provenance</h3>')
        html.append('<div class="table-wrap"><table><tr>')
        for heading in (
            "Timestamp", "Event ID", "Event type", "Username",
            "Source IP", "Session ID", "Log source(s)", "Source record ID(s)",
        ):
            html.append(f"<th>{heading}</th>")
        html.append("</tr>")

        for event in sorted(timeline, key=lambda item: item.get("timestamp", "")):
            source_records = event.get("source_records", [])
            html.append(
                "<tr>"
                f"<td>{safe(event.get('timestamp'))}</td>"
                f"<td>{safe(event.get('event_id'))}</td>"
                f"<td>{safe(event.get('event_type'))}</td>"
                f"<td>{safe(event.get('username'))}</td>"
                f"<td>{safe(event.get('source_ip'))}</td>"
                f"<td>{safe(event.get('session_id'))}</td>"
                f"<td>{safe(_source_names(event))}</td>"
                f"<td>{safe(_source_record_ids(source_records) if source_records else event.get('source_record_id'))}</td>"
                "</tr>"
            )
        html.append("</table></div>")
        html.append("</div>")
        html.append("</section>")

    if reports:
        html.append(FILTER_SCRIPT)

    html.extend([
        "<footer>Generated by TraceHawk Security Engine</footer>",
        "</div>",
        "</body>",
        "</html>",
    ])

    path.write_text("\n".join(html), encoding="utf-8")
