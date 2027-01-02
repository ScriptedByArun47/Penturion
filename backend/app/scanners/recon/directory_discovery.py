"""A07 Directory Discovery agent with optional ffuf (-ac) and soft-404 Python fallback."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from app.config import settings
from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_tool_binary
from app.scanners.transport.pinned_http import create_pinned_client
from app.services.telemetry_service import record_tool_output


COMMON_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api-docs",
    "/v2/api-docs",
    "/admin",
    "/login",
    "/dashboard",
    "/portal",
    "/graphql",
    "/swagger",
    "/swagger-ui.html",
    "/openapi.json",
    "/actuator",
    "/actuator/health",
    "/health",
    "/metrics",
    "/status",
    "/server-status",
    "/console",
    "/debug",
    "/trace",
    "/.well-known/security.txt",
    "/uploads",
    "/backup",
    "/config",
    "/logs",
    "/dev",
    "/staging",
    "/internal",
    "/static",
    "/assets",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
)

DISCOVERED_STATUS_CODES = {200, 204, 301, 302, 401, 403}


def load_wordlist_paths(
    wordlist_path: str | None,
    default_paths: tuple[str, ...],
    max_entries: int = 1000,
) -> tuple[str, ...]:
    """Load custom wordlist entries if configured and readable, else return default_paths."""
    if not wordlist_path:
        return default_paths
    candidate = Path(wordlist_path).expanduser()
    if not candidate.is_file():
        return default_paths
    loaded: list[str] = []
    seen: set[str] = set()
    try:
        for raw_line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines():
            word = raw_line.strip()
            if not word or word.startswith("#"):
                continue
            normalized = word if word.startswith("/") else f"/{word}"
            if normalized not in seen:
                seen.add(normalized)
                loaded.append(normalized)
                if len(loaded) >= max_entries:
                    break
    except OSError:
        return default_paths
    return tuple(loaded) if loaded else default_paths


class DirectoryDiscoveryAgent:
    """Discover application directories using ffuf (-ac) or soft-404-calibrated Python."""

    agent_id = "A07"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        paths: tuple[str, ...] = COMMON_PATHS,
        enable_external_tool: bool = True,
        wordlist_path: str | None = None,
    ) -> None:
        self._custom_paths = paths is not COMMON_PATHS
        self._client_factory = client_factory
        self._paths = paths
        self._enable_external_tool = enable_external_tool
        self._wordlist_path = wordlist_path

    def _configured_wordlist(self, context: AgentExecutionContext) -> str | None:
        return (
            self._wordlist_path
            or (
                str(context.metadata.get("wordlist_path"))
                if context.metadata.get("wordlist_path")
                else None
            )
            or settings.directory_wordlist_path
        )

    def _effective_paths(self, context: AgentExecutionContext, max_entries: int) -> tuple[str, ...]:
        if self._custom_paths:
            return self._paths
        wl = self._configured_wordlist(context)
        return load_wordlist_paths(wl, self._paths, max_entries=max_entries)

    def _run_ffuf(
        self,
        base_url: str,
        context: AgentExecutionContext,
        timeout_seconds: float,
    ) -> list[AssetCandidate] | None:
        """Run ffuf with -ac auto-calibration if installed; return None to fall back."""
        ffuf_bin = resolve_tool_binary("ffuf")
        if not ffuf_bin:
            return None

        clean_base = base_url.rstrip("/")
        words = [p.lstrip("/") for p in self._effective_paths(context, max_entries=2000) if p.lstrip("/")]
        if not words:
            return []

        with tempfile.TemporaryDirectory(prefix="penturion-ffuf-") as tmpdir:
            wl_path = Path(tmpdir) / "words.txt"
            out_path = Path(tmpdir) / "results.json"
            wl_path.write_text("\n".join(words) + "\n", encoding="utf-8")

            rate_limit = int(context.metadata.get("requests_per_second") or 15)
            http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
            cmd = [
                ffuf_bin,
                "-u",
                f"{clean_base}/FUZZ",
                "-w",
                str(wl_path),
                "-ac",
                "-mc",
                "200,204,301,302,307,401,403",
                "-t",
                "10",
                "-rate",
                str(max(1, rate_limit)),
                "-timeout",
                str(max(1, http_timeout)),
                "-of",
                "json",
                "-o",
                str(out_path),
                "-s",
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(5.0, min(timeout_seconds, 60.0)),
                    check=False,
                )
                record_tool_output(
                    f"$ {' '.join(cmd)}\nreturncode={proc.returncode}\n{(getattr(proc, 'stderr', None) or '')[:1000]}"
                )
            except (OSError, subprocess.SubprocessError):
                return None

            if proc.returncode != 0 or not out_path.is_file():
                return None

            try:
                payload = json.loads(out_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None

            results = payload.get("results") or []
            candidates: list[AssetCandidate] = []
            for item in results:
                if not isinstance(item, dict):
                    continue
                found_url = item.get("url")
                if not isinstance(found_url, str) or not found_url:
                    continue
                try:
                    validate_target_in_scope(
                        found_url,
                        context.authorized_value,
                        context.target_type,
                    )
                except ScopeValidationError:
                    continue

                fuzz_word = item.get("input", {}).get("FUZZ", "")
                candidates.append(
                    AssetCandidate(
                        value=found_url,
                        asset_type="directory",
                        metadata={
                            "status_code": item.get("status"),
                            "path": f"/{fuzz_word}" if fuzz_word else urlsplit(found_url).path,
                            "content_length": item.get("length"),
                            "source": "ffuf",
                        },
                    )
                )
            return candidates

    def _baseline_soft404(
        self,
        client: httpx.Client,
        base_url: str,
        context: AgentExecutionContext,
        hostname: str,
        timeout: float,
    ) -> tuple[int, str, int, str] | None:
        """Probe a random nonexistent path to detect catch-all soft-404 responses."""
        canary = urljoin(base_url, f"/.penturion-soft404-{uuid.uuid4().hex[:12]}")
        try:
            validate_target_in_scope(canary, context.authorized_value, context.target_type)
        except ScopeValidationError:
            return None
        if not context.request_limiter.acquire(hostname, timeout=timeout):
            return None
        try:
            resp = client.get(canary)
            if resp.status_code in DISCOVERED_STATUS_CODES:
                raw = resp.content or b""
                ctype = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                digest = hashlib.sha256(raw).hexdigest()
                return resp.status_code, digest, len(raw), ctype
        except httpx.HTTPError:
            return None
        finally:
            context.request_limiter.release(hostname)
        return None

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Directory discovery was cancelled.")

        try:
            base_urls = collect_target_urls(context)
            if not base_urls:
                return AgentResult(
                    agent_id=self.agent_id,
                    success=False,
                    error="Directory discovery received 0 base URLs.",
                )

            configured_wl = self._configured_wordlist(context)
            if configured_wl and not self._custom_paths:
                wl_file = Path(configured_wl).expanduser()
                if not wl_file.is_file():
                    return AgentResult(
                        agent_id=self.agent_id,
                        success=False,
                        error=f"Configured wordlist path does not exist: {configured_wl}",
                    )

            effective_words = self._effective_paths(context, max_entries=2000)
            if not effective_words:
                return AgentResult(
                    agent_id=self.agent_id,
                    success=False,
                    error="Directory discovery wordlist is empty (0 entries).",
                )
            record_tool_output(
                f"A07 start: base_urls={base_urls} wordlist_path={configured_wl or 'builtin'} word_count={len(effective_words)}"
            )

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            candidates: list[AssetCandidate] = []
            seen: set[str] = set()

            factory = self._client_factory or (
                lambda timeout: create_pinned_client(timeout=timeout)
            )
            client = factory(per_request_timeout)
            try:
                for base_url in base_urls:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("Directory discovery was cancelled.")

                    hostname = urlsplit(base_url).hostname or ""
                    soft404 = self._baseline_soft404(
                        client, base_url, context, hostname, per_request_timeout
                    )

                    # Try ffuf (-ac) first when no custom client_factory is injected.
                    if self._enable_external_tool and self._client_factory is None:
                        remaining = max(1.0, deadline - time.monotonic())
                        ffuf_hits = self._run_ffuf(base_url, context, remaining)
                        if ffuf_hits is not None:
                            for cand in ffuf_hits:
                                if cand.value not in seen:
                                    seen.add(cand.value)
                                    candidates.append(cand)
                            continue

                    for path in effective_words[:120]:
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
                                raw = response.content or b""
                                if soft404 is not None and response.status_code == soft404[0]:
                                    base_status, base_hash, base_len, base_ctype = soft404
                                    probe_hash = hashlib.sha256(raw).hexdigest()
                                    probe_ctype = (
                                        response.headers.get("content-type", "")
                                        .split(";", 1)[0]
                                        .strip()
                                        .lower()
                                    )
                                    if probe_hash == base_hash or (
                                        probe_ctype == base_ctype
                                        and abs(len(raw) - base_len) <= 16
                                    ):
                                        continue

                                seen.add(probe_url)
                                candidates.append(
                                    AssetCandidate(
                                        value=probe_url,
                                        asset_type="directory",
                                        metadata={
                                            "status_code": response.status_code,
                                            "path": path,
                                            "content_length": len(raw),
                                            "source": "python",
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
                    metadata={
                        "base_urls": base_urls,
                        "wordlist_path": configured_wl or "builtin",
                        "word_count": len(effective_words),
                        "status": "completed" if candidates else "no_results",
                        "status_reason": (
                            f"Discovered {len(candidates)} accessible paths"
                            if candidates
                            else f"Probed {len(effective_words)} paths across {len(base_urls)} base URLs; no non-404 paths found"
                        ),
                    },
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
