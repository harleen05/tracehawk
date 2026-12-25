from pathlib import Path
from html import escape


def safe(value):
    """Safely convert values into HTML text."""
    return escape(str(value if value is not None else "N/A"))


def generate_html_report(reports, output_path):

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
            * {
                box-sizing: border-box;
            }

            body {
                margin: 0;
                padding: 30px;
                font-family: Arial, sans-serif;
                background: #f3f4f6;
                color: #1f2937;
                line-height: 1.6;
            }

            .container {
                max-width: 1100px;
                margin: auto;
            }

            header {
                background: #111827;
                color: white;
                padding: 28px;
                border-radius: 12px;
                margin-bottom: 25px;
            }

            header h1 {
                margin: 0;
            }

            .incident {
                background: white;
                padding: 25px;
                margin-bottom: 25px;
                border-radius: 12px;
                box-shadow: 0 2px 8px rgba(0,0,0,0.06);
            }

            .summary {
                display: flex;
                flex-wrap: wrap;
                gap: 15px;
                margin: 20px 0;
            }

            .metric {
                flex: 1;
                min-width: 150px;
                padding: 15px;
                background: #f9fafb;
                border: 1px solid #e5e7eb;
                border-radius: 8px;
            }

            .metric strong {
                display: block;
                font-size: 22px;
            }

            .section {
                margin-top: 28px;
            }

            .section h3 {
                border-bottom: 1px solid #e5e7eb;
                padding-bottom: 8px;
            }

            .severity {
                font-weight: bold;
            }

            .critical {
                color: #b91c1c;
            }

            .high {
                color: #c2410c;
            }

            .medium {
                color: #a16207;
            }

            .low {
                color: #15803d;
            }

            .alert {
                background: #f9fafb;
                border: 1px solid #e5e7eb;
                border-left: 4px solid #64748b;
                border-radius: 7px;
                padding: 15px;
                margin: 12px 0;
            }

            .alert h4 {
                margin: 0 0 8px;
            }

            table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 12px;
                font-size: 14px;
            }

            th, td {
                border: 1px solid #e5e7eb;
                padding: 10px;
                text-align: left;
                overflow-wrap: anywhere;
            }

            th {
                background: #f3f4f6;
            }

            .reason {
                margin: 8px 0;
            }

            .muted {
                color: #6b7280;
                font-size: 13px;
            }

            footer {
                text-align: center;
                color: #6b7280;
                margin-top: 30px;
                font-size: 13px;
            }
        </style>
        """,
        "</head>",
        "<body>",
        '<div class="container">',
        """
        <header>
            <h1>TraceHawk Security Investigation</h1>
            <p>Security event correlation and investigation report</p>
        </header>
        """,
    ]

    if not reports:
        html.append(
            '<div class="incident">'
            '<h2>No security incidents identified</h2>'
            '<p>No alerts met the current incident-creation criteria.</p>'
            '</div>'
        )

    for report in reports:

        severity_data = report.get("severity", {})

        severity = severity_data.get("severity", "UNKNOWN")
        severity_class = severity.lower()

        confidence = severity_data.get(
            "confidence", "NOT AVAILABLE"
        )

        confidence_score = severity_data.get(
            "confidence_score", "N/A"
        )

        score = severity_data.get("score", "N/A")

        alerts = report.get("alerts", [])
        timeline = report.get("timeline", [])

        html.append('<section class="incident">')

        html.append(
            f"<h2>{safe(report.get('incident_id'))}</h2>"
        )

        html.append(
            f"<p><strong>User:</strong> "
            f"{safe(report.get('username'))}</p>"
        )

        html.append(
            f'<p class="severity {safe(severity_class)}">'
            f"Severity: {safe(severity)}</p>"
        )

        # -------------------------------------------------
        # INCIDENT SUMMARY
        # -------------------------------------------------

        html.append('<div class="summary">')

        metrics = [
            ("Severity score", score),
            ("Confidence", confidence),
            ("Confidence score", confidence_score),
            ("Detection alerts", len(alerts)),
            ("Timeline events", len(timeline)),
        ]

        for label, value in metrics:
            html.append(
                '<div class="metric">'
                f"<span>{safe(label)}</span>"
                f"<strong>{safe(value)}</strong>"
                '</div>'
            )

        html.append("</div>")

        html.append(
            f"<p><strong>Start:</strong> "
            f"{safe(report.get('start_time'))}</p>"
        )

        html.append(
            f"<p><strong>End:</strong> "
            f"{safe(report.get('end_time'))}</p>"
        )

        # -------------------------------------------------
        # RULE CONTRIBUTIONS
        # -------------------------------------------------

        html.append(
            '<div class="section">'
            '<h3>Severity breakdown</h3>'
        )

        contributions = severity_data.get(
            "rule_contributions", []
        )

        if contributions:

            html.append("""
                <table>
                    <tr>
                        <th>Rule ID</th>
                        <th>Detection</th>
                        <th>Alerts</th>
                        <th>Points</th>
                    </tr>
            """)

            for contribution in contributions:

                html.append(
                    "<tr>"
                    f"<td>{safe(contribution.get('rule_id'))}</td>"
                    f"<td>{safe(contribution.get('rule_name'))}</td>"
                    f"<td>{safe(contribution.get('alert_count'))}</td>"
                    f"<td>{safe(contribution.get('points'))}</td>"
                    "</tr>"
                )

            html.append("</table>")

        else:
            html.append(
                "<p>No rule contribution details available.</p>"
            )

        html.append(
            f"<p><strong>Evidence coverage:</strong> "
            f"{safe(severity_data.get('evidence_coverage', 'N/A'))}%"
            "</p>"
        )

        suppressed = severity_data.get(
            "suppressed_overlapping_rules", []
        )

        if suppressed:
            html.append(
                "<p><strong>Overlapping rules not scored separately:</strong> "
                f"{safe(', '.join(suppressed))}</p>"
            )

        html.append("</div>")

        # -------------------------------------------------
        # INVESTIGATION REASONS
        # -------------------------------------------------

        html.append(
            '<div class="section">'
            '<h3>Investigation reasoning</h3>'
        )

        for reason in severity_data.get("reasons", []):

            html.append(
                f'<p class="reason">• {safe(reason)}</p>'
            )

        html.append("</div>")

        # -------------------------------------------------
        # DETECTION ALERTS AND EVIDENCE
        # -------------------------------------------------

        html.append(
            '<div class="section">'
            '<h3>Detection alerts and supporting evidence</h3>'
        )

        if not alerts:
            html.append("<p>No alerts associated with this incident.</p>")

        for alert in alerts:

            html.append('<div class="alert">')

            html.append(
                f"<h4>{safe(alert.get('rule_id'))} — "
                f"{safe(alert.get('rule_name'))}</h4>"
            )

            html.append(
                f"<p>{safe(alert.get('reason'))}</p>"
            )

            html.append(
                f"<p><strong>Recommended severity:</strong> "
                f"{safe(alert.get('severity_recommendation', 'N/A'))}</p>"
            )

            html.append(
                f"<p><strong>Source IP:</strong> "
                f"{safe(alert.get('source_ip'))}</p>"
            )

            evidence = alert.get("evidence", [])

            if evidence:

                html.append("""
                    <table>
                        <tr>
                            <th>Event ID</th>
                            <th>Timestamp</th>
                            <th>Event type</th>
                            <th>Username</th>
                            <th>Source IP</th>
                        </tr>
                """)

                for item in evidence:

                    html.append(
                        "<tr>"
                        f"<td>{safe(item.get('event_id'))}</td>"
                        f"<td>{safe(item.get('timestamp'))}</td>"
                        f"<td>{safe(item.get('event_type'))}</td>"
                        f"<td>{safe(item.get('username'))}</td>"
                        f"<td>{safe(item.get('source_ip'))}</td>"
                        "</tr>"
                    )

                html.append("</table>")

            else:

                html.append(
                    '<p class="muted">No detailed evidence records '
                    'were attached to this alert.</p>'
                )

            html.append("</div>")

        html.append("</div>")

        # -------------------------------------------------
        # COMPLETE INVESTIGATION TIMELINE
        # -------------------------------------------------

        html.append(
            '<div class="section">'
            '<h3>Complete investigation timeline</h3>'
        )

        html.append("""
            <table>
                <tr>
                    <th>Timestamp</th>
                    <th>Event ID</th>
                    <th>Event type</th>
                    <th>Source IP</th>
                    <th>Session ID</th>
                </tr>
        """)

        for event in sorted(
            timeline,
            key=lambda item: item.get("timestamp", ""),
        ):

            html.append(
                "<tr>"
                f"<td>{safe(event.get('timestamp'))}</td>"
                f"<td>{safe(event.get('event_id'))}</td>"
                f"<td>{safe(event.get('event_type'))}</td>"
                f"<td>{safe(event.get('source_ip'))}</td>"
                f"<td>{safe(event.get('session_id'))}</td>"
                "</tr>"
            )

        html.append("</table>")
        html.append("</div>")

        html.append("</section>")

    html.extend([
        "<footer>",
        "Generated by TraceHawk Security Engine",
        "</footer>",
        "</div>",
        "</body>",
        "</html>",
    ])

    path.write_text(
        "\n".join(html),
        encoding="utf-8",
    )