"""A03 Live Host Discovery agent."""

from __future__ import annotations

import time
from typing import Callable
from urllib.parse import urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import (
    ScopeValidationError,
    host_matches_domain,
    normalize_hostname,
    validate_target_in_scope,
)
from app.scanners.transport.pinned_http import create_pinned_client


class LiveHostDiscoveryAgent:
    """Identify reachable HTTP/HTTPS hosts among in-scope assets."""

    agent_id = "A03"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )

    def _collect_hostnames(self, context: AgentExecutionContext) -> list[str]:
        hostnames: list[str] = []
        seen: set[str] = set()

        def add_host(raw: str) -> None:
            try:
                normalized = normalize_hostname(raw)
            except (ScopeValidationError, ValueError):
                return
            if normalized not in seen:
                seen.add(normalized)
                hostnames.append(normalized)

        for asset in context.discovered_assets:
            if asset.scope_status not in (None, "in_scope"):
                continue
            if asset.asset_type in {"subdomain", "domain"}:
                add_host(asset.value)

        if context.target_type == "domain":
            add_host(context.authorized_value)
        elif context.target_type == "url":
            parsed = urlsplit(context.target)
            if parsed.hostname:
                add_host(parsed.hostname)

        return hostnames

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Live host discovery was cancelled.")

        if context.target_type not in {"domain", "url"}:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error="A03 requires a domain or URL target.",
            )

        hostnames = self._collect_hostnames(context)
        if not hostnames:
            return AgentResult(agent_id=self.agent_id, success=True)

        deadline = time.monotonic() + context.timeout_seconds
        candidates: list[AssetCandidate] = []
        per_request_timeout = min(10.0, float(context.timeout_seconds))

        client = self._client_factory(per_request_timeout)
        try:
            for hostname in hostnames:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "Live host discovery was cancelled."
                    )

                if time.monotonic() >= deadline:
                    return AgentResult(
                        agent_id=self.agent_id,
                        success=False,
                        error="Live host discovery exceeded its timeout.",
                    )

                if context.target_type == "domain":
                    root = normalize_hostname(context.authorized_value)
                    if not host_matches_domain(hostname, root):
                        continue

                for scheme in ("https", "http"):
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled(
                            "Live host discovery was cancelled."
                        )

                    probe_url = f"{scheme}://{hostname}/"
                    try:
                        validate_target_in_scope(
                            probe_url,
                            context.authorized_value,
                            context.target_type,
                        )
                    except ScopeValidationError:
                        continue

                    acquired = context.request_limiter.acquire(
                        hostname, timeout=per_request_timeout
                    )
                    if not acquired:
                        continue

                    try:
                        response = client.get(probe_url)
                        candidates.append(
                            AssetCandidate(
                                value=probe_url,
                                asset_type="live_host",
                                metadata={
                                    "host": hostname,
                                    "scheme": scheme,
                                    "status_code": response.status_code,
                                },
                            )
                        )
                        break
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                asset_candidates=tuple(candidates),
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Live host discovery failed: {exc}",
            )
        finally:
            client.close()
