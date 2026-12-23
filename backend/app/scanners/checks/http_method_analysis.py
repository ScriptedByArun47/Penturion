"""A16 HTTP Method Analysis agent with status validation and evidence."""

from __future__ import annotations

from typing import Callable

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled


UNSAFE_METHODS = {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}


class HTTPMethodAnalysisAgent:
    """Analyze advertised HTTP methods using non-destructive OPTIONS requests."""

    agent_id = "A16"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="OPTIONS",
                client_factory=self._client_factory,
                cancel_message="HTTP method analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            for url, response in responses:
                # Ignore 403/404/405 responses where Allow headers are often generic stubs.
                if response.status_code not in (200, 204):
                    continue

                allow_header = response.headers.get("allow", "")
                if not allow_header:
                    continue

                methods = {
                    m.strip().upper()
                    for m in allow_header.split(",")
                    if m.strip()
                }
                flagged = sorted(methods & UNSAFE_METHODS)

                if flagged:
                    findings.append(
                        ScanFinding(
                            title="Potentially unsafe HTTP methods advertised",
                            severity="low",
                            description=(
                                "The server advertised HTTP methods in the Allow "
                                "header on a 200/204 OPTIONS response."
                            ),
                            evidence={
                                "url": url,
                                "http_status": response.status_code,
                                "allow_header": allow_header,
                                "advertised_methods": sorted(methods),
                                "flagged_methods": flagged,
                                "confidence": "medium",
                            },
                            remediation=(
                                "Disable unused HTTP methods such as TRACE, TRACK, "
                                "PUT, or DELETE on the web server."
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
                error=f"HTTP method analysis failed: {exc}",
            )
