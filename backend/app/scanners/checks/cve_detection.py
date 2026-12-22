"""A13 CVE and Known Vulnerability Detection agent (offline correlation)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.executor import AgentExecutionCancelled


@dataclass(frozen=True)
class KnownVulnerabilityRule:
    """Signature matching a fingerprinted technology to a known CVE."""

    cve_id: str
    product_pattern: re.Pattern[str]
    severity: str
    summary: str
    remediation: str


KNOWN_CVE_RULES: tuple[KnownVulnerabilityRule, ...] = (
    KnownVulnerabilityRule(
        cve_id="CVE-2021-41773",
        product_pattern=re.compile(r"Apache/2\.4\.49\b", re.IGNORECASE),
        severity="critical",
        summary="Apache HTTP Server 2.4.49 path traversal and RCE vulnerability.",
        remediation="Upgrade Apache HTTP Server to 2.4.51 or later.",
    ),
    KnownVulnerabilityRule(
        cve_id="CVE-2021-23017",
        product_pattern=re.compile(r"nginx/1\.18\.0\b", re.IGNORECASE),
        severity="medium",
        summary="nginx 1.18.0 DNS resolver off-by-one heap write vulnerability.",
        remediation="Upgrade nginx to 1.20.1+ or apply vendor security patches.",
    ),
    KnownVulnerabilityRule(
        cve_id="CVE-2019-11043",
        product_pattern=re.compile(r"PHP/7\.[1-3]\.", re.IGNORECASE),
        severity="high",
        summary="Outdated PHP 7.1–7.3 branch with known security vulnerabilities.",
        remediation="Upgrade PHP to a currently supported release.",
    ),
)


class CVEDetectionAgent:
    """Correlate discovered technologies against known CVE signatures offline."""

    agent_id = "A13"

    def __init__(
        self,
        rules: tuple[KnownVulnerabilityRule, ...] = KNOWN_CVE_RULES,
    ) -> None:
        self._rules = rules

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("CVE detection was cancelled.")

        try:
            findings: list[ScanFinding] = []
            seen: set[tuple[str, str]] = set()

            for asset in context.discovered_assets:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("CVE detection was cancelled.")

                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type not in {"technology", "service"}:
                    continue

                for rule in self._rules:
                    if rule.product_pattern.search(asset.value):
                        key = (rule.cve_id, asset.value)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            ScanFinding(
                                title=f"Potential {rule.cve_id} affecting {asset.value}",
                                severity=rule.severity,
                                description=rule.summary,
                                evidence={
                                    "cve_id": rule.cve_id,
                                    "technology": asset.value,
                                    "source_url": asset.metadata.get("url"),
                                },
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
