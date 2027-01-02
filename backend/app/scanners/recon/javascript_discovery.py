"""A09 JavaScript Discovery agent with JS fetching, inline scripts, source maps & endpoints."""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Callable
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.parameter_discovery import (
    extract_html_crawl_details,
    extract_js_api_calls,
)
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.transport.pinned_http import create_pinned_client


SCRIPT_SRC_RE = re.compile(
    r'<script[^>]+src=["\']([^"\']+)["\']',
    re.IGNORECASE,
)

INLINE_SCRIPT_RE = re.compile(
    r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)

SOURCE_MAP_RE = re.compile(
    r"//#\s*sourceMappingURL=([^\s]+)",
)

# LinkFinder-style endpoint extractor for relative API/application paths inside JS.
JS_ENDPOINT_RE = re.compile(
    r"""["'](/(?:api|v\d+|graphql|auth|admin|oauth|rest|internal)[A-Za-z0-9_./?=&%-]{1,120})["']"""
)

_NOISY_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico")
_MAX_JS_ASSETS = 25
_MAX_JS_BYTES = 512 * 1024  # 512 KB per JS file

_JS_LIB_URL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jQuery", re.compile(r"\bjquery[-/@_]?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)),
    ("Bootstrap", re.compile(r"\bbootstrap[-/@_]?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)),
    ("Lodash", re.compile(r"\blodash[-/@_]?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)),
    ("Angular", re.compile(r"\bangular(?:js)?[-/@_]?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)),
    ("Moment", re.compile(r"\bmoment[-/@_]?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)),
    ("Axios", re.compile(r"\baxios[-/@_]?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)),
)

_JS_LIB_BANNER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jQuery", re.compile(r"jQuery\s+(?:JavaScript\s+Library\s+)?v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Bootstrap", re.compile(r"Bootstrap\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Lodash", re.compile(r"@license\s+Lodash\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Angular", re.compile(r"AngularJS\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Moment", re.compile(r"moment\.js\s*(?:version\s*:)?\s*v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Axios", re.compile(r"axios\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
)


def _extract_js_libraries(js_url: str, js_text: str) -> list[str]:
    """Identify versioned client-side JS libraries from URL filenames and header banners."""
    libs: list[str] = []
    seen: set[str] = set()
    header_slice = js_text[:2048] if js_text else ""

    for name, pattern in _JS_LIB_URL_PATTERNS:
        m = pattern.search(js_url)
        if m:
            tag = f"{name}/{m.group(1)}"
            if tag not in seen:
                seen.add(tag)
                libs.append(tag)

    if header_slice:
        for name, pattern in _JS_LIB_BANNER_PATTERNS:
            m = pattern.search(header_slice)
            if m:
                tag = f"{name}/{m.group(1)}"
                if tag not in seen:
                    seen.add(tag)
                    libs.append(tag)

    return libs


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
    """Discover, fetch, and extract endpoints, inline scripts & source maps."""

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
            seen_endpoints: set[str] = set()
            seen_tech: set[str] = set()
            js_targets: list[tuple[str, str]] = []
            candidates: list[AssetCandidate] = []
            findings: list[ScanFinding] = []

            def add_tech_libs(libs: list[str], source_url: str) -> None:
                for lib_tag in libs:
                    if lib_tag in seen_tech:
                        continue
                    seen_tech.add(lib_tag)
                    candidates.append(
                        AssetCandidate(
                            value=lib_tag,
                            asset_type="technology",
                            metadata={"source_js": source_url, "url": source_url},
                        )
                    )

            def add_endpoints(paths: list[str], source_url: str, js_body: str = "") -> None:
                api_calls = {p: (m, keys) for p, m, keys in extract_js_api_calls(js_body)} if js_body else {}
                for path in paths:
                    endpoint_url = urljoin(source_url, path)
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
                    ep_meta: dict[str, object] = {"source_js": source_url, "path": path}
                    if path in api_calls:
                        ep_method, ep_keys = api_calls[path]
                        ep_meta["method"] = ep_method
                        ep_meta["content_type"] = "application/json"
                        ep_meta["form_params"] = ep_keys
                    candidates.append(
                        AssetCandidate(
                            value=endpoint_url,
                            asset_type="endpoint",
                            metadata=ep_meta,
                        )
                    )

            inline_scripts_count = 0
            external_js_count = 0
            for base_url, response in responses:
                body = response.text or ""
                base_href, _links, parser_scripts, _forms = extract_html_crawl_details(body)
                resolve_base = urljoin(base_url, base_href) if base_href else base_url
                raw_script_refs = list(parser_scripts)
                for match in SCRIPT_SRC_RE.finditer(body):
                    raw_script_refs.append(match.group(1).strip())

                for raw_ref in raw_script_refs:
                    resolved, _ = urldefrag(urljoin(resolve_base, raw_ref))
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

                # Extract non-empty inline <script> blocks for A10 secret scanning
                inline_idx = 0
                for match in INLINE_SCRIPT_RE.finditer(body):
                    script_body = match.group(1).strip()
                    if not script_body:
                        continue
                    inline_idx += 1
                    inline_scripts_count += 1
                    inline_id = f"{base_url}#inline-script-{inline_idx}"
                    extracted = _extract_js_endpoints(script_body)
                    meta: dict[str, object] = {
                        "discovered_from": base_url,
                        "inline": True,
                        "content": script_body[: self._max_js_bytes],
                    }
                    if extracted:
                        meta["endpoints_extracted"] = extracted
                    candidates.append(
                        AssetCandidate(
                            value=inline_id,
                            asset_type="javascript_asset",
                            metadata=meta,
                        )
                    )
                    add_endpoints(extracted, base_url, script_body)

                if len(js_targets) >= self._max_js_assets:
                    break

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            factory = self._client_factory or (
                lambda timeout: create_pinned_client(timeout=timeout)
            )
            seen_maps: set[str] = set()

            if js_targets:
                client = factory(per_request_timeout)
                try:
                    for js_url, discovered_from in js_targets:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("JavaScript discovery was cancelled.")
                        if time.monotonic() >= deadline:
                            break

                        hostname = urlsplit(js_url).hostname or ""
                        meta = {"discovered_from": discovered_from}
                        extracted_paths: list[str] = []
                        js_text = ""

                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                js_resp = client.get(js_url)
                                hops = 0
                                curr_url = js_url
                                while js_resp.status_code in (301, 302, 303, 307, 308) and hops < 2:
                                    loc = js_resp.headers.get("location")
                                    if not loc:
                                        break
                                    next_loc, _ = urldefrag(urljoin(curr_url, loc))
                                    try:
                                        validate_target_in_scope(
                                            next_loc,
                                            context.authorized_value,
                                            context.target_type,
                                        )
                                    except ScopeValidationError:
                                        break
                                    hops += 1
                                    curr_url = next_loc
                                    js_resp = client.get(next_loc)

                                if js_resp.status_code == 200 and js_resp.content:
                                    ctype = js_resp.headers.get("content-type", "").lower()
                                    raw = js_resp.content[: self._max_js_bytes]
                                    text = raw.decode("utf-8", errors="replace")
                                    stripped = text.lstrip()
                                    is_js_ctype = any(t in ctype for t in ("javascript", "ecmascript", "jscript"))
                                    if is_js_ctype or ("text/html" not in ctype and not stripped.startswith("<")):
                                        js_text = text
                                        external_js_count += 1
                                        meta["http_status"] = js_resp.status_code
                                        meta["content_type"] = ctype or "application/javascript"
                                        meta["content_length"] = len(js_resp.content)
                                        meta["sha256"] = hashlib.sha256(raw).hexdigest()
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
                        add_endpoints(extracted_paths, js_url, js_text)
                        add_tech_libs(_extract_js_libraries(js_url, js_text), js_url)

                        # Check for exposed .js.map source map when JS body was fetched
                        if js_text:
                            map_match = SOURCE_MAP_RE.search(js_text)
                            map_candidate_url = (
                                urljoin(js_url, map_match.group(1).strip())
                                if map_match
                                else f"{js_url.split('?', 1)[0]}.map"
                            )
                            if (
                                map_candidate_url not in seen_maps
                                and not map_candidate_url.startswith("data:")
                            ):
                                try:
                                    validate_target_in_scope(
                                        map_candidate_url,
                                        context.authorized_value,
                                        context.target_type,
                                    )
                                except ScopeValidationError:
                                    continue

                                map_host = urlsplit(map_candidate_url).hostname or ""
                                if context.request_limiter.acquire(map_host, timeout=per_request_timeout):
                                    try:
                                        map_resp = client.get(map_candidate_url)
                                        if map_resp.status_code == 200 and map_resp.content:
                                            map_ctype = map_resp.headers.get("content-type", "").lower()
                                            if "text/html" not in map_ctype:
                                                parsed_map = json.loads(
                                                    map_resp.content[: self._max_js_bytes].decode(
                                                        "utf-8", errors="replace"
                                                    )
                                                )
                                                if (
                                                    isinstance(parsed_map, dict)
                                                    and parsed_map.get("version") == 3
                                                    and isinstance(parsed_map.get("sources"), list)
                                                ):
                                                    seen_maps.add(map_candidate_url)
                                                    source_paths = [
                                                        str(s) for s in parsed_map["sources"] if isinstance(s, str)
                                                    ][:50]
                                                    sources_content = parsed_map.get("sourcesContent") or []
                                                    combined_src = "\n".join(
                                                        s for s in sources_content if isinstance(s, str)
                                                    )
                                                    add_endpoints(_extract_js_endpoints(combined_src), js_url)
                                                    candidates.append(
                                                        AssetCandidate(
                                                            value=map_candidate_url,
                                                            asset_type="source_map",
                                                            metadata={
                                                                "source_js": js_url,
                                                                "sources_count": len(parsed_map["sources"]),
                                                                "source_paths": source_paths,
                                                                "content": combined_src[: self._max_js_bytes],
                                                            },
                                                        )
                                                    )
                                                    findings.append(
                                                        ScanFinding(
                                                            title="JavaScript source map exposed",
                                                            severity="low",
                                                            description=(
                                                                "A production JavaScript source map (.js.map) is "
                                                                "publicly accessible, exposing original source structure."
                                                            ),
                                                            evidence={
                                                                "url": map_candidate_url,
                                                                "source_js": js_url,
                                                                "sources_count": len(parsed_map["sources"]),
                                                                "source_paths": source_paths[:15],
                                                                "http_status": map_resp.status_code,
                                                                "confidence": "high",
                                                            },
                                                            remediation=(
                                                                "Disable public serving of .map files in production "
                                                                "or restrict access to internal error-tracking systems."
                                                            ),
                                                        )
                                                    )
                                    except (httpx.HTTPError, ValueError):
                                        pass
                                    finally:
                                        context.request_limiter.release(map_host)
                finally:
                    client.close()

            inline_only = external_js_count == 0 and inline_scripts_count > 0
            status_val = "completed" if candidates else "no_results"
            status_reason = (
                f"Pages contain only inline scripts ({inline_scripts_count} inline blocks, 0 external JS files)"
                if inline_only
                else (
                    f"Collected {external_js_count} external JS files and {inline_scripts_count} inline scripts"
                    if candidates
                    else "No external or inline JavaScript assets found on crawled pages"
                )
            )
            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
                asset_candidates=tuple(candidates),
                metadata={
                    "external_js_count": external_js_count,
                    "inline_scripts_count": inline_scripts_count,
                    "inline_only": inline_only,
                    "status": status_val,
                    "status_reason": status_reason,
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"JavaScript discovery failed: {exc}",
            )
