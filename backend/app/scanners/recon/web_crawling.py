"""A05 Web Crawling agent."""

from __future__ import annotations

import re
from typing import Callable
from urllib.parse import urljoin, urldefrag

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope


LINK_RE = re.compile(r'<a[^>]+href=["\']([^"\']+)["\']', re.IGNORECASE)
FORM_RE = re.compile(r'<form[^>]+action=["\']([^"\']+)["\']', re.IGNORECASE)


class WebCrawlingAgent:
    """Discover in-scope application URLs and form endpoints from live hosts."""

    agent_id = "A05"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        max_urls: int = 100,
    ) -> None:
        self._client_factory = client_factory
        self._max_urls = max_urls

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Web crawling was cancelled.",
            )

            seen_urls: set[str] = set()
            candidates: list[AssetCandidate] = []

            def add_candidate(raw_ref: str, base_url: str, asset_type: str) -> None:
                if len(candidates) >= self._max_urls:
                    return
                resolved, _ = urldefrag(urljoin(base_url, raw_ref.strip()))
                if not resolved or resolved in seen_urls:
                    return
                try:
                    validate_target_in_scope(
                        resolved,
                        context.authorized_value,
                        context.target_type,
                    )
                except ScopeValidationError:
                    return
                seen_urls.add(resolved)
                candidates.append(
                    AssetCandidate(
                        value=resolved,
                        asset_type=asset_type,
                        metadata={"discovered_from": base_url},
                    )
                )

            for base_url, response in responses:
                body = response.text or ""
                for match in LINK_RE.finditer(body):
                    add_candidate(match.group(1), base_url, "url")
                for match in FORM_RE.finditer(body):
                    add_candidate(match.group(1), base_url, "endpoint")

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
                error=f"Web crawling failed: {exc}",
            )
