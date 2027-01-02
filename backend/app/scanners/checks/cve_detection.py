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

from app.config import settings
from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_tool_binary


@dataclass(frozen=True)
class CatalogCVERule:
    """Version-range CVE rule loaded from a local JSON catalog or feed."""

    cve_id: str
    product: str
    min_version: tuple[int, ...] | None
    max_version_exclusive: tuple[int, ...] | None
    max_version_inclusive: tuple[int, ...] | None
    severity: str
    summary: str
    remediation: str
    cvss_vector: str | None = None


_DEFAULT_CATALOG_PATH = Path(__file__).resolve().with_name("cve_catalog.json")
_PRODUCT_VERSION_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9._-]{1,40})[/_\s-]v?(\d+(?:\.\d+){1,3})")


def parse_version_tuple(raw: str | None) -> tuple[int, ...] | None:
    """Parse a dotted numeric version string into a comparable 3-tuple."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().lstrip("vV")
    parts = re.findall(r"\d+", cleaned)
    if len(parts) < 2:
        return None
    nums = [int(p) for p in parts[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def version_in_range(
    ver: tuple[int, ...],
    min_ver: tuple[int, ...] | None,
    max_excl: tuple[int, ...] | None,
    max_incl: tuple[int, ...] | None,
) -> bool:
    if min_ver is not None and ver < min_ver:
        return False
    if max_excl is not None and ver >= max_excl:
        return False
    if max_incl is not None and ver > max_incl:
        return False
    return True


def load_cve_catalog(feed_path: str | Path | None = None) -> tuple[CatalogCVERule, ...]:
    """Load built-in cve_catalog.json and optional custom local CVE JSON feed."""
    paths: list[Path] = []
    if _DEFAULT_CATALOG_PATH.is_file():
        paths.append(_DEFAULT_CATALOG_PATH)
    if feed_path:
        extra = Path(feed_path).expanduser()
        if extra.is_file() and extra != _DEFAULT_CATALOG_PATH:
            paths.append(extra)

    rules: list[CatalogCVERule] = []
    seen_ids: set[tuple[str, str]] = set()
    for p in paths:
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, list):
            continue
        for item in payload:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cve_id") or "").strip()
            product = str(item.get("product") or "").strip().lower()
            if not cve_id or not product:
                continue
            key = (cve_id, product)
            if key in seen_ids:
                continue
            seen_ids.add(key)
            rules.append(
                CatalogCVERule(
                    cve_id=cve_id,
                    product=product,
                    min_version=parse_version_tuple(item.get("min_version")),
                    max_version_exclusive=parse_version_tuple(item.get("max_version_exclusive")),
                    max_version_inclusive=parse_version_tuple(item.get("max_version_inclusive")),
                    severity=_normalize_severity(item.get("severity")),
                    summary=str(item.get("summary") or f"Known vulnerability {cve_id} affecting {product}."),
                    remediation=str(item.get("remediation") or "Upgrade to a patched release."),
                    cvss_vector=item.get("cvss_vector"),
                )
            )
    return tuple(rules)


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
        catalog_path: str | Path | None = None,
    ) -> None:
        self._rules = rules
        self._enable_external_tool = enable_external_tool
        self._nuclei_runner = nuclei_runner
        self._catalog_path = catalog_path

    def _run_nuclei(
        self,
        urls: list[str],
        timeout_seconds: float,
        rate_limit: int = 15,
        http_timeout: int = 10,
    ) -> list[str] | None:
        if self._nuclei_runner is not None:
            return self._nuclei_runner(urls, timeout_seconds)

        nuclei_bin = resolve_tool_binary("nuclei")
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

            # 2. Offline Python banner correlation (catalog version ranges + regex rules)
            feed_path = (
                self._catalog_path
                or (
                    str(context.metadata.get("cve_feed_path"))
                    if context.metadata.get("cve_feed_path")
                    else None
                )
                or settings.cve_feed_path
            )
            catalog_rules = load_cve_catalog(feed_path)
            checked_products: list[str] = []

            for asset in context.discovered_assets:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("CVE detection was cancelled.")

                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type not in {"technology", "service"}:
                    continue
                checked_products.append(asset.value)

                # 2a. Version-range matching against local JSON CVE catalog
                for pv_match in _PRODUCT_VERSION_RE.finditer(asset.value):
                    prod_name = pv_match.group(1).lower()
                    parsed_ver = parse_version_tuple(pv_match.group(2))
                    if parsed_ver is None:
                        continue
                    for crule in catalog_rules:
                        if crule.product not in prod_name and prod_name not in crule.product:
                            continue
                        if not version_in_range(
                            parsed_ver,
                            crule.min_version,
                            crule.max_version_exclusive,
                            crule.max_version_inclusive,
                        ):
                            continue
                        key = (crule.cve_id, asset.value)
                        if key in seen_cves:
                            continue
                        seen_cves.add(key)
                        evidence: dict[str, object] = {
                            "source": "python_catalog",
                            "cve_id": crule.cve_id,
                            "technology": asset.value,
                            "matched_banner": pv_match.group(0),
                            "source_url": asset.metadata.get("url"),
                            "confidence": "medium",
                            "note": "Matched via version-range CVE catalog; verify vendor backport status.",
                        }
                        if crule.cvss_vector:
                            evidence["cvss_vector"] = crule.cvss_vector
                        findings.append(
                            ScanFinding(
                                title=f"Potential {crule.cve_id} affecting {asset.value}",
                                severity=crule.severity,
                                description=crule.summary,
                                evidence=evidence,
                                remediation=crule.remediation,
                            )
                        )

                # 2b. Fallback regex rules (deduplicated against catalog hits)
                for rule in self._rules:
                    match = rule.product_pattern.search(asset.value)
                    if match:
                        key = (rule.cve_id, asset.value)
                        if key in seen_cves:
                            continue
                        seen_cves.add(key)
                        evidence = {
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
                metadata={
                    "checked_products": checked_products,
                    "status": "completed" if (findings or checked_products) else "no_results",
                    "status_reason": (
                        f"Checked {len(checked_products)} product/version strings; matched {len(findings)} CVE(s)"
                        if checked_products
                        else "No fingerprinted products received from upstream agents"
                    ),
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"CVE detection failed: {exc}",
            )
