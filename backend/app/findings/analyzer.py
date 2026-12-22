"""Defensive vulnerability analysis and remediation guidance for PENTURION."""

from __future__ import annotations

from app.models.finding import Finding


_PRIORITY_BY_SEVERITY = {
    "critical": "P1 - Immediate",
    "high": "P2 - High",
    "medium": "P3 - Medium",
    "low": "P4 - Low",
    "informational": "P5 - Informational",
}


def _tailored_steps(finding: Finding) -> list[str]:
    title_lower = finding.title.lower()
    steps: list[str] = []

    if "content-security-policy" in title_lower:
        steps.extend(
            [
                "Define a strict Content-Security-Policy (CSP) header starting with default-src 'self'.",
                "Restrict script-src and object-src to trusted origins and disallow unsafe-inline where feasible.",
                "Test in Content-Security-Policy-Report-Only mode before enforcing.",
            ]
        )
    elif "strict-transport-security" in title_lower:
        steps.extend(
            [
                "Enable Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
                "Ensure all HTTP traffic redirects to HTTPS before enabling preload.",
            ]
        )
    elif "cookie" in title_lower:
        steps.extend(
            [
                "Set the Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on session cookies.",
                "Audit all Set-Cookie headers across authentication and session-renewal endpoints.",
            ]
        )
    elif "tls" in title_lower or "certificate" in title_lower:
        steps.extend(
            [
                "Disable deprecated TLS 1.0 and TLS 1.1 protocols on the load balancer or web server.",
                "Enforce TLS 1.2+ with modern AEAD cipher suites and ensure certificates are valid and renewed.",
            ]
        )
    elif ".env" in title_lower or ".git" in title_lower:
        steps.extend(
            [
                "Immediately block public HTTP access to dotfiles and repository metadata at the web server.",
                "Remove sensitive files from the web root and rotate any credentials that may have been exposed.",
            ]
        )

    if finding.remediation:
        steps.append(finding.remediation)

    return steps or ["Review the finding evidence and apply vendor-recommended hardening."]


def analyze_finding(finding: Finding) -> dict[str, object]:
    """Generate structured defensive analysis and remediation guidance for a finding."""
    sev = finding.severity.lower()
    cvss = f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "unscored"

    risk_summary = (
        f"This {sev} severity finding (CVSS {cvss}) identified by {finding.scanner_name} "
        f"indicates: {finding.description}"
    )

    verification_guidance = (
        "After applying the remediation, re-run an authorized PENTURION scan against "
        "the target and confirm this finding no longer appears in the scan results."
    )

    return {
        "finding_id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "cvss_score": finding.cvss_score,
        "priority": _PRIORITY_BY_SEVERITY.get(sev, "P4 - Low"),
        "risk_summary": risk_summary,
        "remediation_steps": _tailored_steps(finding),
        "verification_guidance": verification_guidance,
    }
