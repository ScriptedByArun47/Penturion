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
from app.scanners.recon.parameter_discovery import ExtractedForm, extract_html_inputs
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_tool_binary
from app.scanners.transport.pinned_http import create_pinned_client


LINK_RE = re.compile(r'<a[^>]+href=["\']([^"\']+)["\']', re.IGNORECASE)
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
            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(10.0, min(timeout_seconds, 60.0)),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

        if not out_path.is_file():
            return None
        try:
            return out_path.read_text(encoding="utf-8").splitlines()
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
                            self._max_depth,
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
                            self._max_depth,
                            float(context.timeout_seconds),
                            rate_limit=rate_limit,
                            http_timeout=http_timeout,
                            auth_headers=auth_hdrs,
                        )
                    if katana_lines is not None:
                        katana_candidates = parse_katana_jsonl(katana_lines, context, self._max_urls)
                        if self._katana_runner is not None and self._client_factory is None:
                            return AgentResult(
                                agent_id=self.agent_id,
                                success=True,
                                asset_candidates=tuple(katana_candidates),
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
                if k_key not in seen_assets and len(candidates) < self._max_urls:
                    seen_assets.add(k_key)
                    candidates.append(k_cand)
                if k_cand.asset_type == "url" and k_cand.value not in visited_pages:
                    frontier.append((k_cand.value, 1))

            def add_candidate(
                raw_ref: str,
                base_url: str,
                asset_type: str,
                depth: int,
                extra_meta: dict[str, object] | None = None,
            ) -> None:
                if len(candidates) >= self._max_urls:
                    return
                resolved, _ = urldefrag(urljoin(base_url, raw_ref.strip()))
                if not resolved:
                    return
                method_key = str((extra_meta or {}).get("method") or "GET").upper()
                dedup_key = (asset_type, method_key, resolved)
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
                        asset_type=asset_type,
                        metadata=meta,
                    )
                )
                if asset_type == "url" and depth < self._max_depth and resolved not in visited_pages:
                    frontier.append((resolved, depth + 1))

            def process_html_page(page_url: str, html_body: str, depth: int) -> None:
                links, forms = extract_html_inputs(html_body)
                for href in links:
                    add_candidate(href, page_url, "url", depth)
                for form in forms:
                    raw_action = form.action or page_url
                    resolved_action, _ = urldefrag(urljoin(page_url, raw_action))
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

            for base_url, response in responses:
                body = response.text or ""
                process_html_page(base_url, body, 1)

            raw_auth = context.metadata.get("auth_headers")
            auth_headers: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_auth.items()}
                if isinstance(raw_auth, dict) and raw_auth
                else None
            )

            if frontier and len(candidates) < self._max_urls:
                deadline = time.monotonic() + context.timeout_seconds
                per_request_timeout = min(10.0, float(context.timeout_seconds))
                factory = self._client_factory or (
                    lambda timeout: create_pinned_client(timeout=timeout)
                )
                client = factory(per_request_timeout)
                try:
                    while frontier and len(candidates) < self._max_urls:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("Web crawling was cancelled.")
                        if time.monotonic() >= deadline:
                            break
                        next_url, depth = frontier.popleft()
                        if next_url in visited_pages:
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
                            if resp.status_code == 200 and resp.text:
                                process_html_page(next_url, resp.text, depth)
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)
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
                error=f"Web crawling failed: {exc}",
            )
