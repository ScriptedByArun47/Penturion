"""A13 CVE and Known Vulnerability Detection agent (Nuclei + offline Python fallback)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope


@dataclass(frozen=True)
class KnownVulnerabilityRule:
    """Signature matching a fingerprinted technology to a known CVE."""

    cve_id: str
    product_pattern: re.Pattern[str]
    severity: str
    summary: str
    remediation: str
    cvss_vector: str | None = None


KNOWN_CVE_RULES: tuple[KnownVulnerabilityRule, ...] = (
    KnownVulnerabilityRule(
        cve_id="CVE-2021-41773",
        product_pattern=re.compile(r"Apache/2\.4\.49\b", re.IGNORECASE),
        severity="critical",
        summary="Apache HTTP Server 2.4.49 path traversal and RCE vulnerability.",
        remediation="Upgrade Apache HTTP Server to 2.4.51 or later.",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    KnownVulnerabilityRule(
        cve_id="CVE-2021-42013",
        product_pattern=re.compile(r"Apache/2\.4\.50\b", re.IGNORECASE),
        severity="critical",
        summary="Apache HTTP Server 2.4.50 path traversal and RCE vulnerability.",
        remediation="Upgrade Apache HTTP Server to 2.4.51 or later.",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    KnownVulnerabilityRule(
        cve_id="CVE-2021-23017",
        product_pattern=re.compile(r"nginx/1\.18\.0\b", re.IGNORECASE),
        severity="medium",
        summary="nginx 1.18.0 DNS resolver off-by-one heap write vulnerability.",
        remediation="Upgrade nginx to 1.20.1+ or apply vendor security patches.",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H",
    ),
    KnownVulnerabilityRule(
        cve_id="CVE-2019-11043",
        product_pattern=re.compile(r"PHP/7\.[1-3]\.", re.IGNORECASE),
        severity="high",
        summary="Outdated PHP 7.1–7.3 branch with known security vulnerabilities.",
        remediation="Upgrade PHP to a currently supported release.",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    KnownVulnerabilityRule(
        cve_id="CVE-2020-11022",
        product_pattern=re.compile(r"jQuery/3\.[0-4]\.\d+\b", re.IGNORECASE),
        severity="medium",
        summary="jQuery prior to 3.5.0 contains DOM manipulation XSS vulnerabilities.",
        remediation="Upgrade jQuery to 3.5.0 or later.",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ),
)

_ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "informational"}


def _normalize_severity(raw: str | None) -> str:
    val = (raw or "low").strip().lower()
    if val == "info":
        return "informational"
    return val if val in _ALLOWED_SEVERITIES else "low"


def parse_nuclei_jsonl(
    lines: list[str],
    context: AgentExecutionContext,
) -> list[ScanFinding]:
    """Parse Nuclei JSONL output into validated, in-scope ScanFindings."""
    findings: list[ScanFinding] = []
    seen: set[tuple[str, str]] = set()

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue

        matched_at = item.get("matched-at") or item.get("host") or ""
        if not isinstance(matched_at, str) or not matched_at:
            continue

        try:
            validate_target_in_scope(
                matched_at,
                context.authorized_value,
                context.target_type,
            )
        except ScopeValidationError:
            continue

        template_id = str(item.get("template-id") or "nuclei-template")
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        name = str(info.get("name") or template_id)
        severity = _normalize_severity(info.get("severity"))
        description = str(
            info.get("description")
            or f"Nuclei template '{template_id}' matched at {matched_at}."
        )
        remediation = str(
            info.get("remediation")
            or "Review the matched endpoint and apply the vendor security patch."
        )

        classification = (
            info.get("classification")
            if isinstance(info.get("classification"), dict)
            else {}
        )
        cve_ids = classification.get("cve-id")
        cvss_metrics = classification.get("cvss-metrics")

        dedup_key = (template_id, matched_at)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        evidence: dict[str, object] = {
            "source": "nuclei",
            "template_id": template_id,
            "matched_at": matched_at,
            "matcher_name": item.get("matcher-name"),
            "extracted_results": item.get("extracted-results"),
            "confidence": "high",
        }
        if cve_ids:
            evidence["cve_id"] = cve_ids
        if isinstance(cvss_metrics, str) and cvss_metrics.startswith("CVSS:3.1/"):
            evidence["cvss_vector"] = cvss_metrics
        if item.get("curl-command"):
            evidence["curl_command"] = item.get("curl-command")

        findings.append(
            ScanFinding(
                title=f"{name} ({template_id})",
                severity=severity,
                description=description,
                evidence=evidence,
                remediation=remediation,
            )
        )

    return findings


class CVEDetectionAgent:
    """Detect CVEs via Nuclei (when installed) and offline technology correlation."""

    agent_id = "A13"

    def __init__(
        self,
        rules: tuple[KnownVulnerabilityRule, ...] = KNOWN_CVE_RULES,
        enable_external_tool: bool = True,
        nuclei_runner: Callable[[list[str], float], list[str] | None] | None = None,
    ) -> None:
        self._rules = rules
        self._enable_external_tool = enable_external_tool
        self._nuclei_runner = nuclei_runner

    def _run_nuclei(
        self,
        urls: list[str],
        timeout_seconds: float,
        rate_limit: int = 15,
        http_timeout: int = 10,
    ) -> list[str] | None:
        if self._nuclei_runner is not None:
            return self._nuclei_runner(urls, timeout_seconds)

        if os.getenv("PENTURION_DISABLE_EXTERNAL_TOOLS") == "1":
            return None

        nuclei_bin = shutil.which("nuclei")
        if not nuclei_bin or not urls:
            return None

        with tempfile.TemporaryDirectory(prefix="penturion-nuclei-") as tmpdir:
            targets_path = Path(tmpdir) / "targets.txt"
            out_path = Path(tmpdir) / "results.jsonl"
            targets_path.write_text("\n".join(urls) + "\n", encoding="utf-8")

            cmd = [
                nuclei_bin,
                "-l",
                str(targets_path),
                "-jsonl",
                "-silent",
                "-duc",
                "-severity",
                "low,medium,high,critical",
                "-rate-limit",
                str(max(1, rate_limit)),
                "-timeout",
                str(max(1, http_timeout)),
                "-o",
                str(out_path),
            ]
            try:
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(10.0, min(timeout_seconds, 90.0)),
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return None

            if not out_path.is_file():
                return None

            try:
                return out_path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return None

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("CVE detection was cancelled.")

        try:
            findings: list[ScanFinding] = []
            seen_cves: set[tuple[str, str]] = set()

            # 1. Active Nuclei verification when enabled & available
            if self._enable_external_tool:
                target_urls = collect_target_urls(context)
                if target_urls:
                    rate_limit = int(context.metadata.get("requests_per_second") or 15)
                    http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
                    nuclei_lines = self._run_nuclei(
                        target_urls,
                        float(context.timeout_seconds),
                        rate_limit=rate_limit,
                        http_timeout=http_timeout,
                    )
                    if nuclei_lines:
                        nuclei_findings = parse_nuclei_jsonl(nuclei_lines, context)
                        findings.extend(nuclei_findings)
                        for nf in nuclei_findings:
                            cve = nf.evidence.get("cve_id")
                            if isinstance(cve, str):
                                seen_cves.add((cve, str(nf.evidence.get("matched_at", ""))))
                            elif isinstance(cve, list):
                                for cid in cve:
                                    seen_cves.add((str(cid), str(nf.evidence.get("matched_at", ""))))

            # 2. Offline Python banner correlation (fallback + complementary check)
            for asset in context.discovered_assets:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("CVE detection was cancelled.")

                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type not in {"technology", "service"}:
                    continue

                for rule in self._rules:
                    match = rule.product_pattern.search(asset.value)
                    if match:
                        key = (rule.cve_id, asset.value)
                        if key in seen_cves:
                            continue
                        seen_cves.add(key)
                        evidence: dict[str, object] = {
                            "source": "python_rules",
                            "cve_id": rule.cve_id,
                            "technology": asset.value,
                            "matched_banner": match.group(0),
                            "source_url": asset.metadata.get("url"),
                            "confidence": "medium",
                            "note": "Matched via version banner; verify vendor backport status.",
                        }
                        if rule.cvss_vector:
                            evidence["cvss_vector"] = rule.cvss_vector

                        findings.append(
                            ScanFinding(
                                title=f"Potential {rule.cve_id} affecting {asset.value}",
                                severity=rule.severity,
                                description=rule.summary,
                                evidence=evidence,
                                remediation=rule.remediation,
                            )
                        )

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"CVE detection failed: {exc}",
            )
