"""A15 Cookie Security Analysis agent."""

from __future__ import annotations

from typing import Callable
from urllib.parse import urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled


def _parse_cookie_header(raw_header: str) -> tuple[str, set[str]]:
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    name = parts[0].split("=", 1)[0].strip() if parts else "unknown"
    attrs = {part.lower() for part in parts[1:]}
    return name, attrs


class CookieSecurityAgent:
    """Analyze Set-Cookie security attributes (Secure, HttpOnly, SameSite)."""

    agent_id = "A15"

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
                cancel_message="Cookie security analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            for url, response in responses:
                is_https = urlsplit(url).scheme.lower() == "https"
                raw_cookies = response.headers.get_list("set-cookie")

                for raw_cookie in raw_cookies:
                    name, attrs = _parse_cookie_header(raw_cookie)
                    has_samesite = any(a.startswith("samesite=") for a in attrs)

                    if is_https and "secure" not in attrs:
                        findings.append(
                            ScanFinding(
                                title=f"Cookie '{name}' missing Secure attribute",
                                severity="low",
                                description=(
                                    "Cookies set over HTTPS without the Secure flag "
                                    "may be transmitted over unencrypted HTTP."
                                ),
                                evidence={"url": url, "cookie": name},
                                remediation="Add the Secure attribute to the cookie.",
                            )
                        )

                    if "httponly" not in attrs:
                        findings.append(
                            ScanFinding(
                                title=f"Cookie '{name}' missing HttpOnly attribute",
                                severity="low",
                                description=(
                                    "Cookies without HttpOnly are accessible to "
                                    "client-side JavaScript."
                                ),
                                evidence={"url": url, "cookie": name},
                                remediation=(
                                    "Add the HttpOnly attribute if the cookie is "
                                    "not required by client-side scripts."
                                ),
                            )
                        )

                    if not has_samesite:
                        findings.append(
                            ScanFinding(
                                title=f"Cookie '{name}' missing SameSite attribute",
                                severity="informational",
                                description=(
                                    "Setting SameSite helps protect cookies against "
                                    "cross-site request forgery (CSRF)."
                                ),
                                evidence={"url": url, "cookie": name},
                                remediation=(
                                    "Configure SameSite=Lax or SameSite=Strict "
                                    "unless cross-site delivery is required."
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
                error=f"Cookie security analysis failed: {exc}",
            )
