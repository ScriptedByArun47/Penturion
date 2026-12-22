"""A11 Security Headers Analysis agent."""

from __future__ import annotations

from typing import Callable

import httpx

from app.scanners.adapters.http_scanner import SECURITY_HEADERS
from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled


class SecurityHeadersAgent:
    """Analyze HTTP security response headers on in-scope live hosts."""

    agent_id = "A11"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Security headers analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            for url, response in responses:
                for header, (title, description) in SECURITY_HEADERS.items():
                    if header not in response.headers:
                        findings.append(
                            ScanFinding(
                                title=title,
                                severity="low",
                                description=description,
                                evidence={
                                    "url": url,
                                    "missing_header": header,
                                    "http_status": response.status_code,
                                },
                                remediation=(
                                    f"Review whether the {header} header "
                                    "should be configured for this application."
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
                error=f"Security headers analysis failed: {exc}",
            )
