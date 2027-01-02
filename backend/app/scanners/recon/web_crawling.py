"""A05 Web Crawling agent (Katana + depth-2 Python crawler fallback)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Callable
from urllib.parse import urldefrag, urlencode, urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import collect_target_urls, request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.parameter_discovery import (
    ExtractedForm,
    extract_html_crawl_details,
    extract_js_api_calls,
)
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_tool_binary
from app.scanners.transport.pinned_http import create_pinned_client
from app.services.telemetry_service import record_tool_output


_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:")
_SKIP_PATH_FRAGMENTS = (
    "/logout",
    "/signout",
    "/delete",
    "/remove",
    "/destroy",
    "/revoke",
)
_LOGIN_URL_RE = re.compile(r"/(?:login|signin|sign-in|auth/login|sso/login)(?:$|[/?#])", re.IGNORECASE)
_ROBOTS_LINE_RE = re.compile(r"^(?:allow|disallow|sitemap)\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_STATIC_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
)
_KATANA_EXCLUDE_EXTS = "png,jpg,jpeg,gif,svg,webp,ico,css,woff,woff2,ttf,eot,mp4,mp3,pdf,zip,gz,tar"


def _is_static_asset_url(url: str) -> bool:
    parsed = urlsplit(url)
    if parsed.query:
        return False
    return parsed.path.lower().endswith(_STATIC_EXTENSIONS)


def _should_skip_crawl_url(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(frag in path for frag in _SKIP_PATH_FRAGMENTS)
FORM_RE = re.compile(r'<form[^>]+action=["\']([^"\']+)["\']', re.IGNORECASE)
FORM_BLOCK_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
FORM_ACTION_ATTR_RE = re.compile(r'\baction=["\']([^"\']+)["\']', re.IGNORECASE)
FORM_METHOD_ATTR_RE = re.compile(r'\bmethod=["\']([^"\']+)["\']', re.IGNORECASE)
INPUT_NAME_RE = re.compile(r'<(?:input|select|textarea)\b[^>]*\bname=["\']([^"\']+)["\']', re.IGNORECASE)


def _extract_forms(html: str) -> list[tuple[str, str, list[str]]]:
    """Extract (action, method, field_names) tuples from HTML forms."""
    forms: list[tuple[str, str, list[str]]] = []
    seen_actions: set[str] = set()
    for match in FORM_BLOCK_RE.finditer(html):
        attrs, inner = match.group(1), match.group(2)
        act_m = FORM_ACTION_ATTR_RE.search(attrs)
        if not act_m:
            continue
        action = act_m.group(1).strip()
        seen_actions.add(action)
        meth_m = FORM_METHOD_ATTR_RE.search(attrs)
        method = (meth_m.group(1).strip().upper() if meth_m else "GET")
        fields = list(dict.fromkeys(m.group(1).strip() for m in INPUT_NAME_RE.finditer(inner) if m.group(1).strip()))
        forms.append((action, method, fields))

    for match in FORM_RE.finditer(html):
        action = match.group(1).strip()
        if action not in seen_actions:
            forms.append((action, "GET", []))
    return forms


def parse_katana_jsonl(
    lines: list[str],
    context: AgentExecutionContext,
    max_urls: int = 100,
) -> list[AssetCandidate]:
    """Parse Katana -jsonl output into in-scope url/endpoint AssetCandidates."""
    candidates: list[AssetCandidate] = []
    seen: set[str] = set()

    for raw in lines:
        if len(candidates) >= max_urls:
            break
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue

        req_obj = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        endpoint = req_obj.get("endpoint") or obj.get("url") or ""
        if not isinstance(endpoint, str) or not endpoint:
            continue

        resolved, _ = urldefrag(endpoint.strip())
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
        source = str(req_obj.get("source") or obj.get("source") or resolved)
        tag = str(req_obj.get("tag") or "").lower()
        asset_type = "endpoint" if tag == "form" or "?" in resolved else "url"
        candidates.append(
            AssetCandidate(
                value=resolved,
                asset_type=asset_type,
                metadata={"discovered_from": source, "source": "katana"},
            )
        )
    return candidates


def _run_katana(
    urls: list[str],
    max_depth: int,
    timeout_seconds: float,
    rate_limit: int = 15,
    http_timeout: int = 10,
    auth_headers: dict[str, str] | None = None,
) -> list[str] | None:
    katana_bin = resolve_tool_binary("katana")
    if not katana_bin or not urls:
        return None

    with tempfile.TemporaryDirectory(prefix="penturion-katana-") as tmpdir:
        targets_path = Path(tmpdir) / "urls.txt"
        out_path = Path(tmpdir) / "results.jsonl"
        targets_path.write_text("\n".join(urls) + "\n", encoding="utf-8")

        cmd = [
            katana_bin,
            "-list",
            str(targets_path),
            "-d",
            str(max_depth),
            "-jc",
            "-ef",
            _KATANA_EXCLUDE_EXTS,
            "-jsonl",
            "-silent",
            "-nc",
            "-rl",
            str(max(1, rate_limit)),
            "-timeout",
            str(max(1, http_timeout)),
            "-o",
            str(out_path),
        ]
        if auth_headers:
            for k, v in auth_headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(10.0, min(timeout_seconds, 60.0)),
                check=False,
            )
            record_tool_output(
                f"$ {' '.join(cmd)}\nreturncode={proc.returncode}\n{(getattr(proc, 'stderr', None) or '')[:1000]}"
            )
        except (OSError, subprocess.SubprocessError):
            return None

        if not out_path.is_file():
            return None
        try:
            lines = out_path.read_text(encoding="utf-8").splitlines()
            if lines:
                record_tool_output("\n".join(lines[:100]))
            return lines
        except OSError:
            return None


class WebCrawlingAgent:
    """Discover in-scope application URLs and form endpoints from live hosts."""

    agent_id = "A05"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        max_urls: int = 100,
        max_depth: int = 2,
        enable_external_tool: bool = True,
        katana_runner: Callable[[list[str], int, float], list[str] | None] | None = None,
    ) -> None:
        self._client_factory = client_factory
        self._max_urls = max_urls
        self._max_depth = max(1, max_depth)
        self._enable_external_tool = enable_external_tool
        self._katana_runner = katana_runner

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Web crawling was cancelled.")

        try:
            raw_depth = context.metadata.get("crawl_depth")
            effective_depth = (
                max(1, min(5, int(raw_depth)))
                if raw_depth is not None
                else self._max_depth
            )
            raw_max_urls = context.metadata.get("max_crawl_urls")
            effective_max_urls = (
                max(10, min(500, int(raw_max_urls)))
                if raw_max_urls is not None
                else self._max_urls
            )

            # Collect A07 discovered directories so A05 can crawl them for forms and links.
            dir_seeds: list[str] = []
            for asset in context.discovered_assets:
                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type == "directory":
                    try:
                        validate_target_in_scope(
                            asset.value,
                            context.authorized_value,
                            context.target_type,
                        )
                    except ScopeValidationError:
                        continue
                    if asset.value not in dir_seeds:
                        dir_seeds.append(asset.value)

            # 1. Optional Katana crawl (merged with HTML form extraction below)
            katana_candidates: list[AssetCandidate] = []
            if self._enable_external_tool and (self._katana_runner is not None or self._client_factory is None):
                seed_urls = list(dict.fromkeys([*collect_target_urls(context), *dir_seeds]))
                if seed_urls:
                    if self._katana_runner is not None:
                        katana_lines = self._katana_runner(
                            seed_urls,
                            effective_depth,
                            float(context.timeout_seconds),
                        )
                    else:
                        rate_limit = int(context.metadata.get("requests_per_second") or 15)
                        http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
                        raw_auth = context.metadata.get("auth_headers")
                        auth_hdrs = (
                            {str(k): str(v) for k, v in raw_auth.items()}
                            if isinstance(raw_auth, dict) and raw_auth
                            else None
                        )
                        katana_lines = _run_katana(
                            seed_urls,
                            effective_depth,
                            float(context.timeout_seconds),
                            rate_limit=rate_limit,
                            http_timeout=http_timeout,
                            auth_headers=auth_hdrs,
                        )
                    if katana_lines is not None:
                        katana_candidates = parse_katana_jsonl(katana_lines, context, effective_max_urls)
                        if self._katana_runner is not None and self._client_factory is None:
                            return AgentResult(
                                agent_id=self.agent_id,
                                success=True,
                                asset_candidates=tuple(katana_candidates),
                                metadata={"crawl_depth": effective_depth, "max_urls": effective_max_urls},
                            )

            # 2. Python HTML form/link extraction + BFS crawler (also inspects Katana & A07 pages)
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Web crawling was cancelled.",
            )

            seen_assets: set[tuple[str, str, str]] = set()
            candidates: list[AssetCandidate] = []
            frontier: deque[tuple[str, int]] = deque()
            visited_pages: set[str] = {url for url, _ in responses}

            for d_url in dir_seeds:
                if d_url not in visited_pages:
                    frontier.append((d_url, 1))

            for k_cand in katana_candidates:
                k_method = str(k_cand.metadata.get("method") or "GET").upper()
                k_key = (k_cand.asset_type, k_method, k_cand.value)
                if k_key not in seen_assets and len(candidates) < effective_max_urls:
                    seen_assets.add(k_key)
                    candidates.append(k_cand)
                if (
                    k_cand.asset_type in ("url", "endpoint")
                    and k_method == "GET"
                    and not _is_static_asset_url(k_cand.value)
                    and k_cand.value not in visited_pages
                ):
                    frontier.append((k_cand.value, 1))

            def add_candidate(
                raw_ref: str,
                base_url: str,
                asset_type: str,
                depth: int,
                extra_meta: dict[str, object] | None = None,
            ) -> None:
                if len(candidates) >= effective_max_urls:
                    return
                cleaned = raw_ref.strip()
                if not cleaned or cleaned.lower().startswith(_SKIP_SCHEMES):
                    return
                resolved, _ = urldefrag(urljoin(base_url, cleaned))
                if not resolved or _is_static_asset_url(resolved) or _should_skip_crawl_url(resolved):
                    return
                final_type = "endpoint" if (asset_type == "url" and urlsplit(resolved).query) else asset_type
                method_key = str((extra_meta or {}).get("method") or "GET").upper()
                dedup_key = (final_type, method_key, resolved)
                if dedup_key in seen_assets:
                    return
                try:
                    validate_target_in_scope(
                        resolved,
                        context.authorized_value,
                        context.target_type,
                    )
                except ScopeValidationError:
                    return
                seen_assets.add(dedup_key)
                meta: dict[str, object] = {"discovered_from": base_url}
                if extra_meta:
                    meta.update(extra_meta)
                candidates.append(
                    AssetCandidate(
                        value=resolved,
                        asset_type=final_type,
                        metadata=meta,
                    )
                )
                if (
                    method_key == "GET"
                    and (asset_type == "url" or final_type == "endpoint")
                    and depth < effective_depth
                    and resolved not in visited_pages
                ):
                    frontier.append((resolved, depth + 1))

            login_redirect_urls: list[str] = []

            def process_html_page(page_url: str, html_body: str, depth: int) -> None:
                base_href, links, _script_srcs, forms = extract_html_crawl_details(html_body)
                resolve_base = urljoin(page_url, base_href) if base_href else page_url
                for href in links:
                    add_candidate(href, resolve_base, "url", depth)
                for form in forms:
                    raw_action = form.action or resolve_base
                    resolved_action, _ = urldefrag(urljoin(resolve_base, raw_action))
                    field_names = [f.name for f in form.fields]
                    defaults = {f.name: f.default_value for f in form.fields}
                    input_types = {f.name: f.input_type for f in form.fields}
                    input_locs = {f.name: f.location for f in form.fields}

                    if form.method == "GET" and field_names:
                        qs = urlencode([(f.name, f.default_value) for f in form.fields])
                        sep = "&" if "?" in resolved_action else "?"
                        target_ref = f"{resolved_action}{sep}{qs}"
                    else:
                        target_ref = resolved_action

                    extra: dict[str, object] | None = None
                    if field_names or form.method != "GET" or form.attributes:
                        extra = {
                            "method": form.method,
                            "form_action": resolved_action,
                            "content_type": form.enctype,
                        }
                        if field_names:
                            extra["form_params"] = field_names
                            extra["default_values"] = defaults
                            extra["input_types"] = input_types
                            extra["input_locations"] = input_locs
                        if form.attributes:
                            extra["form_attributes"] = form.attributes
                    add_candidate(target_ref, page_url, "endpoint", depth, extra)
                for js_path, js_method, js_keys in extract_js_api_calls(html_body):
                    add_candidate(
                        js_path,
                        resolve_base,
                        "endpoint",
                        depth,
                        {
                            "method": js_method,
                            "content_type": "application/json",
                            "form_params": js_keys,
                            "source": "inline_js",
                        },
                    )

            for base_url, response in responses:
                if response.status_code in (301, 302, 303, 307, 308):
                    loc = response.headers.get("location")
                    if loc:
                        resolved_loc, _ = urldefrag(urljoin(base_url, loc))
                        if _LOGIN_URL_RE.search(resolved_loc):
                            login_redirect_urls.append(resolved_loc)
                        add_candidate(loc, base_url, "url", 1)
                else:
                    body = response.text or ""
                    process_html_page(base_url, body, 1)

            raw_auth = context.metadata.get("auth_headers")
            auth_headers: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_auth.items()}
                if isinstance(raw_auth, dict) and raw_auth
                else None
            )

            if (frontier or responses) and len(candidates) < effective_max_urls:
                deadline = time.monotonic() + context.timeout_seconds
                per_request_timeout = min(10.0, float(context.timeout_seconds))
                factory = self._client_factory or (
                    lambda timeout: create_pinned_client(timeout=timeout)
                )
                client = factory(per_request_timeout)
                try:
                    # Fetch robots.txt and sitemap.xml on unique origins when crawling
                    seen_origins: set[str] = set()
                    for seed_u, _ in responses:
                        parsed_s = urlsplit(seed_u)
                        origin = f"{parsed_s.scheme}://{parsed_s.netloc}"
                        if origin in seen_origins:
                            continue
                        seen_origins.add(origin)
                        for well_known in (f"{origin}/robots.txt", f"{origin}/sitemap.xml"):
                            try:
                                validate_target_in_scope(well_known, context.authorized_value, context.target_type)
                            except ScopeValidationError:
                                continue
                            wk_host = parsed_s.hostname or ""
                            if not context.request_limiter.acquire(wk_host, timeout=per_request_timeout):
                                continue
                            try:
                                wk_resp = client.get(well_known, headers=auth_headers) if auth_headers else client.get(well_known)
                                if wk_resp.status_code == 200 and wk_resp.text:
                                    if well_known.endswith("robots.txt"):
                                        for m in _ROBOTS_LINE_RE.finditer(wk_resp.text):
                                            p = m.group(1).strip().split("*", 1)[0]
                                            if p and p != "/":
                                                add_candidate(p, origin, "url", 1)
                                    else:
                                        for m in _SITEMAP_LOC_RE.finditer(wk_resp.text):
                                            add_candidate(m.group(1).strip(), origin, "url", 1)
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(wk_host)

                    while frontier and len(candidates) < effective_max_urls:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("Web crawling was cancelled.")
                        if time.monotonic() >= deadline:
                            break
                        next_url, depth = frontier.popleft()
                        if next_url in visited_pages or _should_skip_crawl_url(next_url):
                            continue
                        visited_pages.add(next_url)

                        hostname = urlsplit(next_url).hostname or ""
                        if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            continue
                        try:
                            resp = (
                                client.get(next_url, headers=auth_headers)
                                if auth_headers
                                else client.get(next_url)
                            )
                            if resp.status_code in (301, 302, 303, 307, 308):
                                location = resp.headers.get("location")
                                if location:
                                    resolved_loc, _ = urldefrag(urljoin(next_url, location))
                                    if _LOGIN_URL_RE.search(resolved_loc):
                                        login_redirect_urls.append(resolved_loc)
                                    add_candidate(location, next_url, "url", depth)
                            elif resp.status_code in (200, 201) and resp.text:
                                ctype = resp.headers.get("content-type", "").lower()
                                if not ctype or "html" in ctype or "xhtml" in ctype or "text/plain" in ctype:
                                    process_html_page(next_url, resp.text, depth)
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)
                finally:
                    client.close()

            status_val = "completed" if candidates else "no_results"
            status_reason = (
                f"Crawled {len(visited_pages)} pages and discovered {len(candidates)} URLs/endpoints"
                if candidates
                else (
                    f"Redirected to login page ({login_redirect_urls[0]})"
                    if login_redirect_urls
                    else f"Crawled {len(visited_pages)} pages; no additional in-scope links or forms found"
                )
            )
            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                asset_candidates=tuple(candidates),
                metadata={
                    "crawl_depth": effective_depth,
                    "max_urls": effective_max_urls,
                    "pages_visited": len(visited_pages),
                    "login_redirect_detected": bool(login_redirect_urls),
                    "login_redirect_urls": login_redirect_urls[:10],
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
                error=f"Web crawling failed: {exc}",
            )
