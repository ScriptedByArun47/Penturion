"""A09 JavaScript Discovery agent with JS content fetching and endpoint extraction."""

from __future__ import annotations

import re
import time
from typing import Callable
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.transport.pinned_http import create_pinned_client


SCRIPT_SRC_RE = re.compile(
    r'<script[^>]+src=["\']([^"\']+)["\']',
    re.IGNORECASE,
)

# LinkFinder-style endpoint extractor for relative API/application paths inside JS.
JS_ENDPOINT_RE = re.compile(
    r"""["'](/(?:api|v\d+|graphql|auth|admin|oauth|rest|internal)[A-Za-z0-9_./?=&%-]{1,120})["']"""
)

_NOISY_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico")
_MAX_JS_ASSETS = 25
_MAX_JS_BYTES = 512 * 1024  # 512 KB per JS file


def _extract_js_endpoints(js_text: str) -> list[str]:
    """Extract unique API/application path candidates from JavaScript source."""
    endpoints: list[str] = []
    seen: set[str] = set()
    for match in JS_ENDPOINT_RE.finditer(js_text):
        path = match.group(1).strip()
        lower = path.lower().split("?", 1)[0]
        if any(lower.endswith(ext) for ext in _NOISY_EXTENSIONS):
            continue
        if path not in seen:
            seen.add(path)
            endpoints.append(path)
    return endpoints[:50]


class JavaScriptDiscoveryAgent:
    """Discover, fetch, and extract endpoints from in-scope JavaScript assets."""

    agent_id = "A09"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        max_js_assets: int = _MAX_JS_ASSETS,
        max_js_bytes: int = _MAX_JS_BYTES,
    ) -> None:
        self._client_factory = client_factory
        self._max_js_assets = max_js_assets
        self._max_js_bytes = max_js_bytes

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="JavaScript discovery was cancelled.",
            )

            seen_js: set[str] = set()
            js_targets: list[tuple[str, str]] = []

            for base_url, response in responses:
                body = response.text or ""
                for match in SCRIPT_SRC_RE.finditer(body):
                    resolved, _ = urldefrag(urljoin(base_url, match.group(1).strip()))
                    if not resolved or resolved in seen_js:
                        continue
                    try:
                        validate_target_in_scope(
                            resolved,
                            context.authorized_value,
                            context.target_type,
                        )
                    except ScopeValidationError:
                        continue
                    seen_js.add(resolved)
                    js_targets.append((resolved, base_url))
                    if len(js_targets) >= self._max_js_assets:
                        break
                if len(js_targets) >= self._max_js_assets:
                    break

            candidates: list[AssetCandidate] = []
            seen_endpoints: set[str] = set()
            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            factory = self._client_factory or (
                lambda timeout: create_pinned_client(timeout=timeout)
            )

            if js_targets:
                client = factory(per_request_timeout)
                try:
                    for js_url, discovered_from in js_targets:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("JavaScript discovery was cancelled.")
                        if time.monotonic() >= deadline:
                            break

                        hostname = urlsplit(js_url).hostname or ""
                        meta: dict[str, object] = {"discovered_from": discovered_from}
                        extracted_paths: list[str] = []

                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                js_resp = client.get(js_url)
                                if js_resp.status_code == 200 and js_resp.content:
                                    ctype = js_resp.headers.get("content-type", "").lower()
                                    raw = js_resp.content[: self._max_js_bytes]
                                    text = raw.decode("utf-8", errors="replace")
                                    stripped = text.lstrip()
                                    if "text/html" not in ctype and not stripped.startswith("<"):
                                        meta["http_status"] = js_resp.status_code
                                        meta["content_length"] = len(js_resp.content)
                                        meta["content"] = text
                                        extracted_paths = _extract_js_endpoints(text)
                                        if extracted_paths:
                                            meta["endpoints_extracted"] = extracted_paths
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(hostname)

                        candidates.append(
                            AssetCandidate(
                                value=js_url,
                                asset_type="javascript_asset",
                                metadata=meta,
                            )
                        )

                        for path in extracted_paths:
                            endpoint_url = urljoin(js_url, path)
                            if endpoint_url in seen_endpoints:
                                continue
                            try:
                                validate_target_in_scope(
                                    endpoint_url,
                                    context.authorized_value,
                                    context.target_type,
                                )
                            except ScopeValidationError:
                                continue
                            seen_endpoints.add(endpoint_url)
                            candidates.append(
                                AssetCandidate(
                                    value=endpoint_url,
                                    asset_type="endpoint",
                                    metadata={"source_js": js_url, "path": path},
                                )
                            )
                finally:
                    client.close()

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
