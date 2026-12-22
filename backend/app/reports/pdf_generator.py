"""PDF report generation for PENTURION using ReportLab."""

from __future__ import annotations

from datetime import datetime
from io import BytesIO
from typing import Iterable
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.finding import Finding


def generate_scan_pdf_report(
    *,
    project_name: str,
    target_value: str,
    target_type: str,
    scan_id: str,
    scan_status: str,
    generated_at: datetime,
    severity_counts: dict[str, int],
    findings: Iterable[Finding],
) -> bytes:
    """Render a structured PENTURION security assessment report as PDF bytes."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        title="PENTURION Security Assessment Report",
    )
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("PENTURION Security Assessment Report", styles["Title"]))
    story.append(Spacer(1, 12))

    summary_rows = [
        ["Project", project_name],
        ["Target", f"{target_value} ({target_type})"],
        ["Scan ID", scan_id],
        ["Status", scan_status],
        ["Generated", generated_at.isoformat()],
    ]
    summary_table = Table(summary_rows, colWidths=[120, 380])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 16))

    story.append(Paragraph("Severity Summary", styles["Heading2"]))
    sev_rows = [["Severity", "Count"]] + [
        [sev.capitalize(), str(severity_counts.get(sev, 0))]
        for sev in ("critical", "high", "medium", "low", "informational")
    ]
    sev_table = Table(sev_rows, colWidths=[250, 250])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sev_table)
    story.append(Spacer(1, 16))

    story.append(Paragraph("Detailed Findings", styles["Heading2"]))
    finding_list = list(findings)
    if not finding_list:
        story.append(Paragraph("No findings were recorded for this scan.", styles["Normal"]))
    else:
        for idx, finding in enumerate(finding_list, start=1):
            cvss_text = (
                f"{finding.cvss_score:.1f}"
                if finding.cvss_score is not None
                else "N/A"
            )
            header = (
                f"{idx}. [{escape(finding.severity.upper())}] "
                f"{escape(finding.title)} "
                f"(Scanner: {escape(finding.scanner_name)}, CVSS: {cvss_text})"
            )
            story.append(Paragraph(header, styles["Heading3"]))
            story.append(
                Paragraph(
                    f"<b>Description:</b> {escape(finding.description)}",
                    styles["Normal"],
                )
            )
            story.append(
                Paragraph(
                    f"<b>Remediation:</b> {escape(finding.remediation or 'N/A')}",
                    styles["Normal"],
                )
            )
            story.append(Spacer(1, 8))

    doc.build(story)
    return buffer.getvalue()
