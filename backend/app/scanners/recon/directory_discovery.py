"""A07 Directory Discovery agent."""

from __future__ import annotations

import time
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.transport.pinned_http import create_pinned_client


COMMON_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/api",
    "/admin",
    "/login",
)

DISCOVERED_STATUS_CODES = {200, 301, 302, 401, 403}


class DirectoryDiscoveryAgent:
    """Discover common application directories and paths on live hosts."""

    agent_id = "A07"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        paths: tuple[str, ...] = COMMON_PATHS,
    ) -> None:
        self._client_factory = client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        self._paths = paths

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Directory discovery was cancelled.")

        try:
            base_urls = collect_target_urls(context)
            if not base_urls:
                return AgentResult(agent_id=self.agent_id, success=True)

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            candidates: list[AssetCandidate] = []
            seen: set[str] = set()

            client = self._client_factory(per_request_timeout)
            try:
                for base_url in base_urls:
                    hostname = urlsplit(base_url).hostname or ""
                    for path in self._paths:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled(
                                "Directory discovery was cancelled."
                            )
                        if time.monotonic() >= deadline:
                            return AgentResult(
                                agent_id=self.agent_id,
                                success=False,
                                error="Directory discovery exceeded its timeout.",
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
                            if response.status_code in DISCOVERED_STATUS_CODES:
                                seen.add(probe_url)
                                candidates.append(
                                    AssetCandidate(
                                        value=probe_url,
                                        asset_type="directory",
                                        metadata={
                                            "status_code": response.status_code,
                                            "path": path,
                                        },
                                    )
                                )
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)

                return AgentResult(
                    agent_id=self.agent_id,
                    success=True,
                    asset_candidates=tuple(candidates),
                )
            finally:
                client.close()
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Directory discovery failed: {exc}",
            )
