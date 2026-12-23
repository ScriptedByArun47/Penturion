"""A11 Security Headers Analysis agent with scheme/redirect filtering and rich evidence."""

from __future__ import annotations

from typing import Callable
from urllib.parse import urlsplit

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
            seen: set[tuple[str, str]] = set()

            for url, response in responses:
                # Redirect stubs (3xx) typically omit application security headers.
                if 300 <= response.status_code < 400:
                    continue

                parsed = urlsplit(url)
                origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
                is_https = parsed.scheme.lower() == "https"

                present_headers = {
                    h: response.headers.get(h)
                    for h in SECURITY_HEADERS
                    if h in response.headers
                }

                for header, (title, description) in SECURITY_HEADERS.items():
                    # HSTS is only valid over HTTPS; flagging it on plain HTTP is a false positive.
                    if header == "strict-transport-security" and not is_https:
                        continue

                    if header not in response.headers:
                        key = (origin, header)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            ScanFinding(
                                title=title,
                                severity="low",
                                description=description,
                                evidence={
                                    "url": url,
                                    "missing_header": header,
                                    "http_status": response.status_code,
                                    "content_type": response.headers.get("content-type", ""),
                                    "present_security_headers": present_headers,
                                    "confidence": "high",
                                },
                                remediation=(
                                    f"Configure the {header} response header "
                                    "on production HTTP responses."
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
