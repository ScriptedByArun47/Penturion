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
    (
        ".NET stack trace",
        re.compile(r"Server Error in '/' Application\.|System\.[A-Za-z0-9_.]+Exception:.*\n\s*at\s+"),
    ),
    (
        "Node.js stack trace",
        re.compile(r"(?:TypeError|ReferenceError|SyntaxError|Error):[^\n]+\n\s+at\s+[^\n]+\.m?js:\d+:\d+"),
    ),
    (
        "Ruby / Rails stack trace",
        re.compile(r"\S+\.rb:\d+:in\s+`[^']+'|ActionController::RoutingError"),
    ),
)

_INTERNAL_IP_RE = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12})\b")
_IGNORED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "test.com", "localhost"}


def _is_valid_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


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

                internal_ips = sorted(
                    {m.group(1) for m in _INTERNAL_IP_RE.finditer(body) if _is_valid_ipv4(m.group(1))}
                )
                if internal_ips and (host, "internal_ip") not in seen_errors:
                    seen_errors.add((host, "internal_ip"))
                    findings.append(
                        ScanFinding(
                            title="Internal IPv4 address disclosed in HTTP response",
                            severity="low",
                            description="The HTTP response body contains private RFC1918 IPv4 address(es).",
                            evidence={
                                "url": url,
                                "internal_ips": internal_ips[:10],
                                "http_status": response.status_code,
                                "confidence": "high",
                            },
                            remediation="Remove internal network addresses from client-facing responses and headers.",
                        )
                    )

                emails = sorted(
                    {
                        m.group(1)
                        for m in _EMAIL_RE.finditer(body)
                        if m.group(1).split("@", 1)[1].lower() not in _IGNORED_EMAIL_DOMAINS
                    }
                )
                if emails and (host, "email") not in seen_errors:
                    seen_errors.add((host, "email"))
                    findings.append(
                        ScanFinding(
                            title="Email address(es) disclosed in HTTP response",
                            severity="informational",
                            description="The HTTP response body exposes contact or developer email address(es).",
                            evidence={
                                "url": url,
                                "emails": emails[:10],
                                "http_status": response.status_code,
                                "confidence": "medium",
                            },
                            remediation="Avoid exposing internal or developer email addresses in public responses.",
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
