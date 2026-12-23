"""A14 Information Disclosure Analysis agent with excerpt evidence & deduplication."""

from __future__ import annotations

import re
from typing import Callable
from urllib.parse import urlsplit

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
    (
        "Python traceback",
        re.compile(r"""Traceback \(most recent call last\):\s*\n\s*File ["']"""),
    ),
    (
        "SQL error message",
        re.compile(
            r"SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax; check the manual|Warning:\s*mysql_fetch_",
            re.IGNORECASE,
        ),
    ),
    (
        "PHP fatal error",
        re.compile(r"(?:Fatal error|Parse error):\s+.+\s+in\s+.+\s+on line\s+\d+"),
    ),
    (
        "Java stack trace",
        re.compile(r'Exception in thread "[^"]+"\s+[a-zA-Z0-9_.]+Exception'),
    ),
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
            seen_headers: set[tuple[str, str, str]] = set()
            seen_errors: set[tuple[str, str]] = set()

            for url, response in responses:
                host = urlsplit(url).netloc.lower()

                server_val = response.headers.get("server")
                if server_val and SERVER_VERSION_PATTERN.search(server_val):
                    hkey = (host, "server", server_val)
                    if hkey not in seen_headers:
                        seen_headers.add(hkey)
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
                                    "http_status": response.status_code,
                                    "confidence": "high",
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
                        hkey = (host, header, val)
                        if hkey not in seen_headers:
                            seen_headers.add(hkey)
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
                                        "http_status": response.status_code,
                                        "confidence": "high",
                                    },
                                    remediation=(
                                        f"Remove or suppress the {header} header "
                                        "in production responses."
                                    ),
                                )
                            )

                body = response.text or ""
                for label, pattern in ERROR_PATTERNS:
                    match = pattern.search(body)
                    if match:
                        ekey = (url, label)
                        if ekey in seen_errors:
                            continue
                        seen_errors.add(ekey)
                        start = max(0, match.start() - 20)
                        end = min(len(body), match.end() + 120)
                        excerpt = body[start:end].strip()
                        findings.append(
                            ScanFinding(
                                title=f"Potential {label} disclosed in response",
                                severity="medium",
                                description=(
                                    f"The HTTP response body contains a {label}."
                                ),
                                evidence={
                                    "url": url,
                                    "pattern": label,
                                    "http_status": response.status_code,
                                    "matched_excerpt": excerpt,
                                    "confidence": "high",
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
