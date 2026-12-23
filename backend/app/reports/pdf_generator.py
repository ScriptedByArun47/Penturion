"""Formal Penetration Testing PDF report generation for PENTURION using ReportLab."""

from __future__ import annotations

import json
from datetime import datetime
from io import BytesIO
from typing import Any, Iterable
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.findings.analyzer import _tailored_steps
from app.models.finding import Finding


_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}

_SEVERITY_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#1d4ed8"),
    "informational": colors.HexColor("#475569"),
}

_SEVERITY_BG = {
    "critical": colors.HexColor("#fee2e2"),
    "high": colors.HexColor("#ffedd5"),
    "medium": colors.HexColor("#fef3c7"),
    "low": colors.HexColor("#dbeafe"),
    "informational": colors.HexColor("#f1f5f9"),
}


def _overall_risk_rating(severity_counts: dict[str, int]) -> tuple[str, colors.Color]:
    if severity_counts.get("critical", 0) > 0:
        return "CRITICAL", _SEVERITY_COLORS["critical"]
    if severity_counts.get("high", 0) > 0:
        return "HIGH", _SEVERITY_COLORS["high"]
    if severity_counts.get("medium", 0) > 0:
        return "MODERATE", _SEVERITY_COLORS["medium"]
    if severity_counts.get("low", 0) > 0:
        return "LOW", _SEVERITY_COLORS["low"]
    return "MINIMAL", colors.HexColor("#15803d")


def _format_evidence_block(evidence: dict[str, Any] | None) -> str:
    if not evidence:
        return "No structured evidence recorded."
    try:
        rendered = json.dumps(evidence, indent=2, default=str)
    except (TypeError, ValueError):
        rendered = str(evidence)
    if len(rendered) > 1200:
        rendered = rendered[:1200] + "\n... [truncated]"
    return escape(rendered).replace("\n", "<br/>").replace(" ", "&nbsp;")


def _draw_header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(
        0.75 * inch,
        0.5 * inch,
        "CONFIDENTIAL — PENTURION AUTHORIZED PENETRATION TESTING REPORT",
    )
    canvas.drawRightString(
        letter[0] - 0.75 * inch,
        0.5 * inch,
        f"Page {doc.page}",
    )
    canvas.restoreState()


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
    scan_type: str = "full",
    audience: str = "technical",
    include_summary: bool = True,
    include_scope: bool = True,
    include_evidence: bool = True,
    authorization_scope: str | None = None,
    authorization_expires_at: datetime | None = None,
    executions: Iterable[Any] = (),
) -> bytes:
    """Render a formal penetration testing assessment report as PDF bytes."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
        title=f"PENTURION Assessment Report - {project_name}",
    )

    base_styles = getSampleStyleSheet()
    styles = {
        "banner_title": ParagraphStyle(
            "BannerTitle",
            parent=base_styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=colors.white,
            alignment=0,
        ),
        "banner_sub": ParagraphStyle(
            "BannerSub",
            parent=base_styles["Normal"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#cbd5e1"),
        ),
        "h2": ParagraphStyle(
            "SectionH2",
            parent=base_styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=12,
            spaceAfter=6,
        ),
        "h3": ParagraphStyle(
            "FindingH3",
            parent=base_styles["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=6,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "Body",
            parent=base_styles["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            textColor=colors.HexColor("#1e293b"),
        ),
        "muted": ParagraphStyle(
            "Muted",
            parent=base_styles["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            textColor=colors.HexColor("#475569"),
        ),
        "code": ParagraphStyle(
            "CodeBlock",
            parent=base_styles["Code"],
            fontName="Courier",
            fontSize=7.5,
            leading=10,
            textColor=colors.HexColor("#e2e8f0"),
            backColor=colors.HexColor("#0f172a"),
            borderPadding=6,
        ),
    }

    finding_list = sorted(
        list(findings),
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity.lower(), 5),
            -(f.cvss_score or 0.0),
        ),
    )
    exec_list = list(executions)
    risk_label, risk_color = _overall_risk_rating(severity_counts)
    total_findings = len(finding_list)

    story: list[Any] = []

    # 1. Cover / Header Banner
    banner_table = Table(
        [
            [
                Paragraph("PENTURION Penetration Testing Report", styles["banner_title"]),
            ],
            [
                Paragraph(
                    f"Formal Security Assessment &middot; {escape(project_name)} &middot; {escape(target_value)}",
                    styles["banner_sub"],
                ),
            ],
        ],
        colWidths=[7.0 * inch],
    )
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("TOPPADDING", (0, 0), (-1, 0), 18),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 16),
                ("LEFTPADDING", (0, 0), (-1, -1), 16),
                ("RIGHTPADDING", (0, 0), (-1, -1), 16),
            ]
        )
    )
    story.append(banner_table)
    story.append(Spacer(1, 14))

    # Document Metadata Table
    meta_rows = [
        ["Project / Engagement", escape(project_name), "Overall Risk Rating", risk_label],
        ["Primary Target", f"{escape(target_value)} ({escape(target_type)})", "Scan Profile", scan_type.upper()],
        ["Scan ID", escape(scan_id), "Scan Status", scan_status.capitalize()],
        ["Report Audience", audience.capitalize(), "Generated (UTC)", generated_at.strftime("%Y-%m-%d %H:%M")],
    ]
    meta_table = Table(
        meta_rows,
        colWidths=[1.35 * inch, 2.35 * inch, 1.35 * inch, 1.95 * inch],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTNAME", (3, 0), (3, 0), "Helvetica-Bold"),
                ("TEXTCOLOR", (3, 0), (3, 0), risk_color),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 14))

    # 2. Executive Summary
    if include_summary:
        story.append(Paragraph("1. Executive Summary", styles["h2"]))
        crit = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        med = severity_counts.get("medium", 0)
        low = severity_counts.get("low", 0)
        info = severity_counts.get("informational", 0)

        if total_findings == 0:
            exec_narrative = (
                f"An authorized security assessment was conducted against <b>{escape(target_value)}</b> "
                f"within the <b>{escape(project_name)}</b> engagement. No validated vulnerabilities were "
                "identified during this assessment window."
            )
        else:
            exec_narrative = (
                f"An authorized penetration test was executed against <b>{escape(target_value)}</b> "
                f"under the <b>{escape(project_name)}</b> engagement. The assessment identified "
                f"<b>{total_findings} validated finding(s)</b>: {crit} Critical, {high} High, "
                f"{med} Medium, {low} Low, and {info} Informational. "
            )
            if crit + high > 0:
                exec_narrative += (
                    "Immediate engineering attention is recommended for Critical and High severity "
                    "exposures to prevent unauthorized data access or service compromise."
                )
            else:
                exec_narrative += (
                    "No Critical or High severity vulnerabilities were detected; remediation should "
                    "focus on defense-in-depth hardening."
                )

        story.append(Paragraph(exec_narrative, styles["body"]))
        story.append(Spacer(1, 10))

        sev_rows: list[list[Any]] = [["Severity", "Count", "Share", "Recommended SLA"]]
        sla_map = {
            "critical": "Immediate (24-72 hours)",
            "high": "High Priority (7 days)",
            "medium": "Planned (30 days)",
            "low": "Hardening (90 days)",
            "informational": "Advisory / Best Practice",
        }
        for sev in ("critical", "high", "medium", "low", "informational"):
            cnt = severity_counts.get(sev, 0)
            pct = f"{round((cnt / total_findings) * 100)}%" if total_findings > 0 else "0%"
            sev_rows.append([sev.capitalize(), str(cnt), pct, sla_map[sev]])

        sev_table = Table(
            sev_rows,
            colWidths=[1.4 * inch, 0.9 * inch, 0.9 * inch, 3.8 * inch],
        )
        sev_style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]
        for idx, sev in enumerate(("critical", "high", "medium", "low", "informational"), start=1):
            sev_style.append(("BACKGROUND", (0, idx), (0, idx), _SEVERITY_BG[sev]))
            sev_style.append(("TEXTCOLOR", (0, idx), (0, idx), _SEVERITY_COLORS[sev]))
            sev_style.append(("FONTNAME", (0, idx), (0, idx), "Helvetica-Bold"))
        sev_table.setStyle(TableStyle(sev_style))
        story.append(sev_table)
        story.append(Spacer(1, 14))

    # 3. Scope, Authorization & Methodology
    if include_scope:
        story.append(Paragraph("2. Scope, Authorization & Methodology", styles["h2"]))
        scope_text = authorization_scope or target_value
        expiry_text = (
            authorization_expires_at.strftime("%Y-%m-%d")
            if authorization_expires_at is not None
            else "Recorded in authorization ledger"
        )
        scope_rows = [
            ["Authorized Target", escape(target_value)],
            ["Approved Scope", escape(scope_text)],
            ["Permission Expiry", expiry_text],
            [
                "Assessment Method",
                "Scope-enforced, rate-limited automated reconnaissance and vulnerability verification (A01-A16).",
            ],
        ]
        scope_table = Table(scope_rows, colWidths=[1.6 * inch, 5.4 * inch])
        scope_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(scope_table)

        if exec_list:
            story.append(Spacer(1, 10))
            story.append(Paragraph("Agent Pipeline Coverage", styles["h3"]))
            exec_rows = [["Agent", "Name", "Status", "Duration", "Assets", "Findings"]]
            for ex in exec_list:
                dur = f"{round((ex.duration_ms or 0) / 1000, 1)}s" if ex.duration_ms else "-"
                exec_rows.append(
                    [
                        escape(str(ex.agent_id)),
                        escape(str(ex.agent_name)),
                        escape(str(ex.status).capitalize()),
                        dur,
                        str(ex.assets_discovered),
                        str(ex.findings_count),
                    ]
                )
            exec_table = Table(
                exec_rows,
                colWidths=[0.65 * inch, 2.55 * inch, 1.0 * inch, 0.9 * inch, 0.9 * inch, 1.0 * inch],
            )
            exec_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(exec_table)

        story.append(Spacer(1, 14))

    # 4. Findings Summary Matrix & Detailed Findings
    story.append(Paragraph("3. Validated Findings & Technical Evidence", styles["h2"]))
    if not finding_list:
        story.append(
            Paragraph("No findings were recorded for this scan.", styles["body"])
        )
    else:
        matrix_rows = [["#", "Severity", "CVSS", "Finding Title", "Agent", "Status"]]
        for idx, f in enumerate(finding_list, start=1):
            cvss_val = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "N/A"
            status_val = str(getattr(f, "status", "new") or "new").replace("_", " ").title()
            matrix_rows.append(
                [
                    str(idx),
                    f.severity.upper(),
                    cvss_val,
                    Paragraph(escape(f.title), styles["body"]),
                    escape(f.scanner_name),
                    status_val,
                ]
            )
        matrix_table = Table(
            matrix_rows,
            colWidths=[0.35 * inch, 0.95 * inch, 0.6 * inch, 3.25 * inch, 0.85 * inch, 1.0 * inch],
        )
        matrix_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(matrix_table)
        story.append(PageBreak())

        for idx, finding in enumerate(finding_list, start=1):
            sev_key = finding.severity.lower()
            sev_color = _SEVERITY_COLORS.get(sev_key, colors.HexColor("#475569"))
            cvss_text = (
                f"{finding.cvss_score:.1f}"
                if finding.cvss_score is not None
                else "N/A"
            )
            vector_text = finding.cvss_vector or "N/A"
            triage_status = str(getattr(finding, "status", "new") or "new").replace("_", " ").title()

            header_bar = Table(
                [
                    [
                        Paragraph(
                            f"<b>{idx}. {escape(finding.title)}</b>",
                            ParagraphStyle(
                                "FTitle",
                                parent=styles["body"],
                                textColor=colors.white,
                                fontSize=10,
                            ),
                        ),
                        Paragraph(
                            f"<b>{escape(finding.severity.upper())}</b>",
                            ParagraphStyle(
                                "FSev",
                                parent=styles["body"],
                                textColor=colors.white,
                                alignment=2,
                                fontSize=9.5,
                            ),
                        ),
                    ]
                ],
                colWidths=[5.6 * inch, 1.4 * inch],
            )
            header_bar.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                        ("PADDING", (0, 0), (-1, -1), 7),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ]
                )
            )
            story.append(header_bar)

            story.append(
                Paragraph(
                    f"<b>Agent:</b> {escape(finding.scanner_name)} &nbsp;|&nbsp; "
                    f"<b>CVSS 3.1:</b> {cvss_text} ({escape(vector_text)}) &nbsp;|&nbsp; "
                    f"<b>Triage Status:</b> {escape(triage_status)}",
                    styles["muted"],
                )
            )
            story.append(Spacer(1, 6))
            story.append(
                Paragraph(
                    f"<b>Risk &amp; Description:</b> {escape(finding.description)}",
                    styles["body"],
                )
            )
            story.append(Spacer(1, 6))

            if include_evidence:
                story.append(Paragraph("<b>Validated Evidence:</b>", styles["body"]))
                story.append(Spacer(1, 3))
                story.append(
                    Paragraph(
                        _format_evidence_block(finding.evidence),
                        styles["code"],
                    )
                )
                story.append(Spacer(1, 6))

            steps = _tailored_steps(finding)
            story.append(Paragraph("<b>Remediation Guidance:</b>", styles["body"]))
            for step in steps:
                story.append(
                    Paragraph(f"&bull; {escape(step)}", styles["body"])
                )
            story.append(Spacer(1, 14))

    doc.build(story, onFirstPage=_draw_header_footer, onLaterPages=_draw_header_footer)
    return buffer.getvalue()
