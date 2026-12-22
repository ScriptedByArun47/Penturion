"""A10 Secret and Credential Analysis agent (offline analysis)."""

from __future__ import annotations

import re

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.executor import AgentExecutionCancelled


SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "AWS Access Key ID",
        "high",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "Private Key Material",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "Hardcoded API Secret Assignment",
        "medium",
        re.compile(
            r"""(?:api_key|apikey|secret_key|auth_token)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']""",
            re.IGNORECASE,
        ),
    ),
)


def _mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


class SecretAnalysisAgent:
    """Analyze discovered JavaScript assets offline for exposed secrets."""

    agent_id = "A10"

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Secret analysis was cancelled.")

        try:
            findings: list[ScanFinding] = []

            for asset in context.discovered_assets:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("Secret analysis was cancelled.")

                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type != "javascript_asset":
                    continue

                content = asset.metadata.get("content")
                if not isinstance(content, str) or not content:
                    continue

                for label, severity, pattern in SECRET_PATTERNS:
                    match = pattern.search(content)
                    if match:
                        raw_val = match.group(1) if match.lastindex else match.group(0)
                        findings.append(
                            ScanFinding(
                                title=f"Potential {label} exposed in JavaScript asset",
                                severity=severity,
                                description=(
                                    f"A pattern matching {label} was detected in "
                                    "client-side JavaScript."
                                ),
                                evidence={
                                    "asset": asset.value,
                                    "pattern": label,
                                    "masked_match": _mask_secret(raw_val),
                                },
                                remediation=(
                                    "Remove secrets from client-side code, rotate any "
                                    "exposed credentials, and move sensitive operations "
                                    "to the backend."
                                ),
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
                error=f"Secret analysis failed: {exc}",
            )
