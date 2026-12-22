"""A09 JavaScript Discovery agent."""

from __future__ import annotations

import re
from typing import Callable
from urllib.parse import urldefrag, urljoin

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope


SCRIPT_SRC_RE = re.compile(
    r'<script[^>]+src=["\']([^"\']+)["\']',
    re.IGNORECASE,
)


class JavaScriptDiscoveryAgent:
    """Discover and inventory in-scope JavaScript assets from HTML responses."""

    agent_id = "A09"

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
                cancel_message="JavaScript discovery was cancelled.",
            )

            seen: set[str] = set()
            candidates: list[AssetCandidate] = []

            for base_url, response in responses:
                body = response.text or ""
                for match in SCRIPT_SRC_RE.finditer(body):
                    resolved, _ = urldefrag(urljoin(base_url, match.group(1).strip()))
                    if not resolved or resolved in seen:
                        continue
                    try:
                        validate_target_in_scope(
                            resolved,
                            context.authorized_value,
                            context.target_type,
                        )
                    except ScopeValidationError:
                        continue
                    seen.add(resolved)
                    candidates.append(
                        AssetCandidate(
                            value=resolved,
                            asset_type="javascript_asset",
                            metadata={"discovered_from": base_url},
                        )
                    )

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
                error=f"JavaScript discovery failed: {exc}",
            )
