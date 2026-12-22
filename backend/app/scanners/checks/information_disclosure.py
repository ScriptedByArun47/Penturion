"""A14 Information Disclosure Analysis agent."""

from __future__ import annotations

import re
from typing import Callable

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled


DISCLOSURE_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
)

SERVER_VERSION_PATTERN = re.compile(r"/\d+\.\d+")

ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("SQL error message", re.compile(r"SQLSTATE\[|You have an error in your SQL syntax", re.IGNORECASE)),
    ("PHP fatal error", re.compile(r"Fatal error:.*on line \d+")),
)


class InformationDisclosureAgent:
    """Identify verbose server banners and sensitive error messages."""

    agent_id = "A14"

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
                cancel_message="Information disclosure analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            for url, response in responses:
                server_val = response.headers.get("server")
                if server_val and SERVER_VERSION_PATTERN.search(server_val):
                    findings.append(
                        ScanFinding(
                            title="Verbose Server header discloses software version",
                            severity="informational",
                            description=(
                                "The Server HTTP response header exposes product "
                                "and version details."
                            ),
                            evidence={
                                "url": url,
                                "header": "server",
                                "value": server_val,
                            },
                            remediation=(
                                "Configure the web server or reverse proxy to "
                                "omit detailed version numbers from the Server header."
                            ),
                        )
                    )

                for header in DISCLOSURE_HEADERS:
                    val = response.headers.get(header)
                    if val:
                        findings.append(
                            ScanFinding(
                                title=f"Technology disclosure via {header} header",
                                severity="low",
                                description=(
                                    f"The {header} response header exposes "
                                    "underlying technology details."
                                ),
                                evidence={
                                    "url": url,
                                    "header": header,
                                    "value": val,
                                },
                                remediation=(
                                    f"Remove or suppress the {header} header "
                                    "in production responses."
                                ),
                            )
                        )

                body = response.text or ""
                for label, pattern in ERROR_PATTERNS:
                    if pattern.search(body):
                        findings.append(
                            ScanFinding(
                                title=f"Potential {label} disclosed in response",
                                severity="medium",
                                description=(
                                    f"The HTTP response body appears to contain a {label}."
                                ),
                                evidence={
                                    "url": url,
                                    "pattern": label,
                                    "http_status": response.status_code,
                                },
                                remediation=(
                                    "Disable debug error pages in production and "
                                    "return generic error responses."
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
                error=f"Information disclosure analysis failed: {exc}",
            )
