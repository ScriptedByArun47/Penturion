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
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import collect_target_urls, request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.transport.pinned_http import create_pinned_client


LINK_RE = re.compile(r'<a[^>]+href=["\']([^"\']+)["\']', re.IGNORECASE)
FORM_RE = re.compile(r'<form[^>]+action=["\']([^"\']+)["\']', re.IGNORECASE)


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
) -> list[str] | None:
    if os.getenv("PENTURION_DISABLE_EXTERNAL_TOOLS") == "1":
        return None
    katana_bin = shutil.which("katana")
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
            # 1. Optional Katana crawl when no custom client_factory is injected
            if self._enable_external_tool and self._client_factory is None:
                seed_urls = collect_target_urls(context)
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
                        katana_lines = _run_katana(
                            seed_urls,
                            self._max_depth,
                            float(context.timeout_seconds),
                            rate_limit=rate_limit,
                            http_timeout=http_timeout,
                        )
                    if katana_lines is not None:
                        return AgentResult(
                            agent_id=self.agent_id,
                            success=True,
                            asset_candidates=tuple(
                                parse_katana_jsonl(katana_lines, context, self._max_urls)
                            ),
                        )

            # 2. Pure-Python BFS crawler fallback (depth 1 -> max_depth)
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Web crawling was cancelled.",
            )

            seen_urls: set[str] = set()
            candidates: list[AssetCandidate] = []
            frontier: deque[tuple[str, int]] = deque()
            visited_pages: set[str] = {url for url, _ in responses}

            def add_candidate(raw_ref: str, base_url: str, asset_type: str, depth: int) -> None:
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
                if asset_type == "url" and depth < self._max_depth and resolved not in visited_pages:
                    frontier.append((resolved, depth + 1))

            for base_url, response in responses:
                body = response.text or ""
                for match in LINK_RE.finditer(body):
                    add_candidate(match.group(1), base_url, "url", 1)
                for match in FORM_RE.finditer(body):
                    add_candidate(match.group(1), base_url, "endpoint", 1)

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
                            resp = client.get(next_url)
                            if resp.status_code == 200 and resp.text:
                                for match in LINK_RE.finditer(resp.text):
                                    add_candidate(match.group(1), next_url, "url", depth)
                                for match in FORM_RE.finditer(resp.text):
                                    add_candidate(match.group(1), next_url, "endpoint", depth)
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
