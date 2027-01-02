"""A16 HTTP Method Analysis agent with status validation and TRACE echo verification."""

from __future__ import annotations

import uuid
from typing import Callable
from urllib.parse import urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.transport.pinned_http import create_pinned_client


UNSAFE_METHODS = {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}


class HTTPMethodAnalysisAgent:
    """Analyze advertised HTTP methods and verify TRACE echo (XST)."""

    agent_id = "A16"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory

    def _verify_trace_echo(
        self,
        url: str,
        context: AgentExecutionContext,
    ) -> tuple[bool, int | None]:
        """Send a benign TRACE request with a canary header to confirm XST echo."""
        canary = f"penturion-xst-{uuid.uuid4().hex[:10]}"
        per_request_timeout = min(10.0, float(context.timeout_seconds))
        factory = self._client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        hostname = urlsplit(url).hostname or ""
        if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
            return False, None
        client = factory(per_request_timeout)
        try:
            resp = client.request("TRACE", url, headers={"X-Penturion-Trace": canary})
            echoed = resp.status_code == 200 and canary in (resp.text or "")
            return echoed, resp.status_code
        except httpx.HTTPError:
            return False, None
        finally:
            client.close()
            context.request_limiter.release(hostname)

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="OPTIONS",
                client_factory=self._client_factory,
                cancel_message="HTTP method analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            allowed_by_url: dict[str, list[str]] = {}
            for url, response in responses:
                allow_header = response.headers.get("allow", "")
                if allow_header:
                    allowed_by_url[url] = sorted(
                        {m.strip().upper() for m in allow_header.split(",") if m.strip()}
                    )
                # Ignore 403/404/405 responses where Allow headers are often generic stubs.
                if response.status_code not in (200, 204):
                    continue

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

                if "TRACE" in methods:
                    echoed, trace_status = self._verify_trace_echo(url, context)
                    if echoed:
                        findings.append(
                            ScanFinding(
                                title="Cross-Site Tracing (XST) confirmed via TRACE echo",
                                severity="medium",
                                description=(
                                    "The server responded to an HTTP TRACE request and echoed "
                                    "custom request headers back in the response body."
                                ),
                                evidence={
                                    "url": url,
                                    "http_status": trace_status,
                                    "xst_confirmed": True,
                                    "confidence": "high",
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                                },
                                remediation="Disable the HTTP TRACE method on the web server / reverse proxy.",
                            )
                        )

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
                metadata={
                    "allowed_methods": allowed_by_url,
                    "status": "completed" if (findings or allowed_by_url) else "no_results",
                    "status_reason": (
                        f"Checked OPTIONS on {len(responses)} URL(s); allowed methods recorded for {len(allowed_by_url)}"
                        if responses
                        else "No URLs available for OPTIONS check"
                    ),
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"HTTP method analysis failed: {exc}",
            )
