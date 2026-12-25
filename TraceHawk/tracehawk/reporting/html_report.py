from pathlib import Path
from html import escape


def generate_html_report(reports, output_path):

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    html = [
        "<!DOCTYPE html>",
        "<html>",
        "<head>",
        "<title>TraceHawk Investigation Report</title>",
        """
        <style>
            body {
                font-family: Arial, sans-serif;
                background: #101827;
                color: #e5e7eb;
                padding: 30px;
            }

            .incident {
                background: #1e293b;
                padding: 20px;
                margin-bottom: 20px;
                border-radius: 10px;
            }

            .high {
                color: #f87171;
            }

            .medium {
                color: #fbbf24;
            }

            .low {
                color: #4ade80;
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }

            td, th {
                padding: 10px;
                border-bottom: 1px solid #475569;
                text-align: left;
            }
        </style>
        """,
        "</head>",
        "<body>",
        "<h1>TraceHawk Security Investigation</h1>",
        "<p>Generated security investigation report</p>"
    ]

    for report in reports:

        severity = report["severity"]["severity"]

        html.append('<div class="incident">')

        html.append(
            f"<h2>{escape(report['incident_id'])}</h2>"
        )

        html.append(
            f"<h3 class='{severity.lower()}'>"
            f"Severity: {escape(severity)}</h3>"
        )

        html.append(
            f"<p>User: {escape(report['username'])}</p>"
        )

        html.append("<h3>Investigation timeline</h3>")
        html.append("<table>")
        html.append(
            "<tr><th>Timestamp</th>"
            "<th>Event</th><th>Source IP</th></tr>"
        )

        for event in report["timeline"]:

            html.append(
                "<tr>"
                f"<td>{escape(event['timestamp'])}</td>"
                f"<td>{escape(event['event_type'])}</td>"
                f"<td>{escape(str(event['source_ip']))}</td>"
                "</tr>"
            )

        html.append("</table>")

        html.append("<h3>Investigation reasons</h3>")

        for reason in report["severity"]["reasons"]:

            html.append(
                f"<p>• {escape(reason)}</p>"
            )

        html.append("</div>")

    html.extend([
        "</body>",
        "</html>"
    ])

    path.write_text(
        "\n".join(html),
        encoding="utf-8"
    )