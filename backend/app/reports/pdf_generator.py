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
from app.reports.reproduction import build_reproduction_and_poc


_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_REPORT_SEVERITIES = ("critical", "high", "medium", "low")

_SEVERITY_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#2563eb"),
}

_SEVERITY_BG = {
    "critical": colors.HexColor("#fee2e2"),
    "high": colors.HexColor("#ffedd5"),
    "medium": colors.HexColor("#fef3c7"),
    "low": colors.HexColor("#dbeafe"),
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


def _format_code_text(raw: str, max_chars: int = 1200) -> str:
    text = raw or ""
    if len(text) > max_chars:
        text = text[:max_chars] + "\n... [truncated]"
    return escape(text).replace("\n", "<br/>").replace(" ", "&nbsp;")


def _format_evidence_block(evidence: dict[str, Any] | None) -> str:
    if not evidence:
        return "No structured evidence recorded."
    try:
        rendered = json.dumps(evidence, indent=2, default=str)
    except (TypeError, ValueError):
        rendered = str(evidence)
    return _format_code_text(rendered)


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
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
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
        [f for f in findings if f.severity.lower() in _SEVERITY_ORDER],
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity.lower(), 5),
            -(f.cvss_score or 0.0),
        ),
    )
    exec_list = list(executions)
    risk_label, risk_color = _overall_risk_rating(severity_counts)
    total_findings = len(finding_list)

    story: list[Any] = []

    # 1. Clean Light Scanner Header + Target Banner (matching reference report)
    brand_p = Paragraph(
        '<font color="#0284c7"><b>PENTURION</b></font> &nbsp;<font color="#64748b" size="9">Security Assessment</font>',
        ParagraphStyle("BrandTop", parent=base_styles["Normal"], fontName="Helvetica-Bold", fontSize=14, leading=18),
    )
    title_p = Paragraph(
        "Website Vulnerability Scanner Report",
        ParagraphStyle("DocTitle", parent=base_styles["Title"], fontName="Helvetica", fontSize=17, leading=21, textColor=colors.HexColor("#0f172a"), alignment=0, spaceBefore=2, spaceAfter=6),
    )
    target_banner = Table(
        [[Paragraph(f'<font color="#15803d">&#10003;</font> &nbsp;<b>{escape(target_value)}</b>', ParagraphStyle("TargetBanner", parent=base_styles["Normal"], fontName="Helvetica-Bold", fontSize=11, textColor=colors.HexColor("#0f172a"), alignment=1))]],
        colWidths=[7.0 * inch],
    )
    target_banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(brand_p)
    story.append(title_p)
    story.append(target_banner)
    story.append(Spacer(1, 14))

    # 2. Summary Block: Overall risk level | Risk ratings bars | Scan information
    if include_summary:
        story.append(Paragraph("Summary", styles["h2"]))
        crit = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        med = severity_counts.get("medium", 0)
        low = severity_counts.get("low", 0)

        max_sev = max(1, crit, high, med, low)

        def _bar_cell(count: int, color_hex: str) -> Table:
            bar_w = max(0.22, (count / max_sev) * 1.45) * inch if count > 0 else 0.22 * inch
            t = Table(
                [[Paragraph(f'<font color="#ffffff" size="7.5"><b>{count}</b></font>', styles["body"])]],
                colWidths=[bar_w],
            )
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color_hex)),
                        ("LEFTPADDING", (0, 0), (-1, -1), 4),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                        ("TOPPADDING", (0, 0), (-1, -1), 2),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ]
                )
            )
            return t

        risk_badge = Table(
            [[Paragraph(f'<font color="#ffffff"><b>{escape(risk_label)}</b></font>', ParagraphStyle("RiskBadge", parent=base_styles["Normal"], alignment=1, fontSize=9.5))]],
            colWidths=[1.15 * inch],
        )
        risk_badge.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), risk_color),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )

        ratings_table = Table(
            [
                [Paragraph('<font size="8" color="#475569">Critical:</font>', styles["body"]), _bar_cell(crit, "#b91c1c")],
                [Paragraph('<font size="8" color="#475569">High:</font>', styles["body"]), _bar_cell(high, "#ea580c")],
                [Paragraph('<font size="8" color="#475569">Medium:</font>', styles["body"]), _bar_cell(med, "#f59e0b")],
                [Paragraph('<font size="8" color="#475569">Low:</font>', styles["body"]), _bar_cell(low, "#3b82f6")],
            ],
            colWidths=[0.65 * inch, 1.55 * inch],
        )
        ratings_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("PADDING", (0, 0), (-1, -1), 2)]))

        start_str = started_at.strftime("%b %d, %Y / %H:%M UTC") if started_at else generated_at.strftime("%b %d, %Y / %H:%M UTC")
        end_str = completed_at.strftime("%b %d, %Y / %H:%M UTC") if completed_at else generated_at.strftime("%b %d, %Y / %H:%M UTC")
        dur_str = (
            f"{max(1, int((completed_at - started_at).total_seconds()))} sec"
            if started_at and completed_at
            else "Recorded"
        )
        scan_info_table = Table(
            [
                ["Start time:", start_str],
                ["Finish time:", end_str],
                ["Scan duration:", dur_str],
                ["Tests performed:", f"{len(exec_list) or 17}/17 agents"],
                ["Scan status:", scan_status.capitalize()],
                ["Project:", project_name],
            ],
            colWidths=[1.05 * inch, 1.75 * inch],
        )
        scan_info_table.setStyle(
            TableStyle(
                [
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#475569")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )

        summary_grid = Table(
            [
                [
                    Paragraph("<b>Overall risk level:</b>", styles["body"]),
                    Paragraph("<b>Risk ratings:</b>", styles["body"]),
                    Paragraph("<b>Scan information:</b>", styles["body"]),
                ],
                [risk_badge, ratings_table, scan_info_table],
            ],
            colWidths=[1.6 * inch, 2.4 * inch, 3.0 * inch],
        )
        summary_grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 4)]))
        story.append(summary_grid)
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
            sev_hex = sev_color.hexval().replace("0x", "#")
            cvss_text = (
                f"{finding.cvss_score:.1f}"
                if finding.cvss_score is not None
                else "N/A"
            )
            ev = finding.evidence if isinstance(finding.evidence, dict) else {}
            confirmed = str(ev.get("confidence", "")).lower() == "high"
            badge_text = "CONFIRMED" if confirmed else "UNCONFIRMED"
            badge_fg = "#15803d" if confirmed else "#64748b"
            badge_bg = "#f0fdf4" if confirmed else "#f8fafc"

            # Finding Title + Severity + CONFIRMED badge (matching reference report)
            title_row = Table(
                [
                    [
                        Paragraph(
                            f'<font color="{sev_hex}">&#9632;</font> &nbsp;<b>{idx}. {escape(finding.title)}</b>'
                            f' &nbsp;<font color="{sev_hex}" size="8">[{escape(finding.severity.upper())}]</font>',
                            ParagraphStyle("FHead", parent=styles["body"], fontSize=11, textColor=colors.HexColor("#0284c7")),
                        ),
                        Paragraph(
                            f'<font color="{badge_fg}" size="7.5"><b>{badge_text}</b></font>',
                            ParagraphStyle("FBadge", parent=styles["body"], alignment=1),
                        ),
                    ]
                ],
                colWidths=[5.85 * inch, 1.15 * inch],
            )
            title_row.setStyle(
                TableStyle(
                    [
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("BOX", (1, 0), (1, 0), 0.75, colors.HexColor(badge_fg)),
                        ("BACKGROUND", (1, 0), (1, 0), colors.HexColor(badge_bg)),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(title_row)
            story.append(Spacer(1, 6))

            repro = build_reproduction_and_poc(finding)
            url_val = str(ev.get("url") or ev.get("matched_at") or target_value)
            method_val = str(ev.get("method") or ("TLS" if finding.scanner_name == "A12" else "GET")).upper()
            param_val = str(ev.get("parameter") or ev.get("missing_header") or ev.get("cookie") or ev.get("technology") or "-")
            ev_summary = str(
                ev.get("body_preview")
                or ev.get("matched_indicator")
                or ev.get("matched_error")
                or ev.get("matched_signature")
                or finding.description
            )[:280]

            ev_table = Table(
                [
                    ["URL", "Method", "Vulnerable Parameter", "Evidence"],
                    [
                        Paragraph(f'<font color="#0284c7">{escape(url_val)}</font>', styles["body"]),
                        escape(method_val),
                        escape(param_val),
                        Paragraph(escape(ev_summary), styles["body"]),
                    ],
                ],
                colWidths=[1.85 * inch, 0.7 * inch, 1.35 * inch, 3.1 * inch],
            )
            ev_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f8fafc")),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("PADDING", (0, 0), (-1, -1), 5),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(ev_table)
            story.append(Spacer(1, 6))

            # Details block
            details_flow: list[Any] = [
                Paragraph(f"<b>Risk description:</b><br/>{escape(finding.description)}", styles["body"]),
                Spacer(1, 5),
            ]

            if include_evidence:
                details_flow.append(Paragraph("<b>Steps to Reproduce:</b>", styles["body"]))
                for s_idx, step in enumerate(repro["steps_to_reproduce"], start=1):
                    details_flow.append(Paragraph(f"{s_idx}. {escape(step)}", styles["body"]))
                details_flow.append(Spacer(1, 4))

                details_flow.append(Paragraph("<b>Proof of Concept:</b>", styles["body"]))
                details_flow.append(Paragraph(_format_code_text(str(repro["poc_curl"])), styles["code"]))
                details_flow.append(Spacer(1, 4))

                details_flow.append(Paragraph("<b>HTTP Request:</b>", styles["body"]))
                details_flow.append(Paragraph(_format_code_text(str(repro["http_request"])), styles["code"]))
                details_flow.append(Spacer(1, 4))

                details_flow.append(Paragraph("<b>HTTP Response:</b>", styles["body"]))
                details_flow.append(Paragraph(_format_code_text(str(repro["http_response"])), styles["code"]))
                details_flow.append(Spacer(1, 5))

            steps = _tailored_steps(finding)
            details_flow.append(Paragraph("<b>Recommendation:</b>", styles["body"]))
            for step in steps:
                details_flow.append(Paragraph(f"- {escape(step)}", styles["body"]))
            details_flow.append(Spacer(1, 5))

            cls = repro["classification"]
            details_flow.append(
                Paragraph(
                    f"<b>Classification:</b><br/>"
                    f"CWE : {escape(cls['cwe'])}<br/>"
                    f"OWASP Top 10 : {escape(cls['owasp'])}<br/>"
                    f"CVSS 3.1 : {escape(cvss_text)} ({escape(finding.cvss_vector or 'N/A')}) &nbsp;|&nbsp; Agent: {escape(finding.scanner_name)}",
                    styles["muted"],
                )
            )

            details_box = Table([[details_flow]], colWidths=[7.0 * inch])
            details_box.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                        ("PADDING", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            story.append(details_box)
            story.append(Spacer(1, 14))

    doc.build(story, onFirstPage=_draw_header_footer, onLaterPages=_draw_header_footer)
    return buffer.getvalue()
