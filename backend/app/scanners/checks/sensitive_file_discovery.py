"""A08 Sensitive File Discovery agent."""

from __future__ import annotations

import time
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.transport.pinned_http import create_pinned_client


SENSITIVE_PATHS: tuple[tuple[str, str, str], ...] = (
    ("/.env", "high", "Environment configuration file (.env) may expose credentials"),
    ("/.git/HEAD", "high", "Exposed Git repository metadata (/.git/HEAD)"),
    ("/config.json", "medium", "Exposed configuration file (/config.json)"),
    ("/backup.zip", "medium", "Exposed backup archive (/backup.zip)"),
    ("/phpinfo.php", "low", "Exposed PHP diagnostic page (/phpinfo.php)"),
)


class SensitiveFileDiscoveryAgent:
    """Identify exposed configuration, repository, and backup files."""

    agent_id = "A08"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        sensitive_paths: tuple[tuple[str, str, str], ...] = SENSITIVE_PATHS,
    ) -> None:
        self._client_factory = client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        self._sensitive_paths = sensitive_paths

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Sensitive file discovery was cancelled.")

        try:
            base_urls = collect_target_urls(context)
            if not base_urls:
                return AgentResult(agent_id=self.agent_id, success=True)

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            findings: list[ScanFinding] = []
            seen: set[str] = set()

            client = self._client_factory(per_request_timeout)
            try:
                for base_url in base_urls:
                    hostname = urlsplit(base_url).hostname or ""
                    for path, severity, title in self._sensitive_paths:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled(
                                "Sensitive file discovery was cancelled."
                            )
                        if time.monotonic() >= deadline:
                            return AgentResult(
                                agent_id=self.agent_id,
                                success=False,
                                error="Sensitive file discovery exceeded its timeout.",
                            )

                        probe_url = urljoin(base_url, path)
                        if probe_url in seen:
                            continue

                        try:
                            validate_target_in_scope(
                                probe_url,
                                context.authorized_value,
                                context.target_type,
                            )
                        except ScopeValidationError:
                            continue

                        if not context.request_limiter.acquire(
                            hostname, timeout=per_request_timeout
                        ):
                            continue

                        try:
                            response = client.get(probe_url)
                            if response.status_code == 200 and response.content:
                                seen.add(probe_url)
                                findings.append(
                                    ScanFinding(
                                        title=title,
                                        severity=severity,
                                        description=(
                                            f"The sensitive path {path} returned HTTP 200."
                                        ),
                                        evidence={
                                            "url": probe_url,
                                            "http_status": response.status_code,
                                            "content_length": len(response.content),
                                        },
                                        remediation=(
                                            f"Restrict public access to {path} or remove "
                                            "it from the web root."
                                        ),
                                    )
                                )
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)

                return AgentResult(
                    agent_id=self.agent_id,
                    success=True,
                    findings=tuple(findings),
                )
            finally:
                client.close()
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Sensitive file discovery failed: {exc}",
            )
