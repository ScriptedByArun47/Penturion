"""A03 Live Host Discovery agent (ProjectDiscovery httpx + pinned_http fallback)."""

from __future__ import annotations

import json
import subprocess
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
from app.scanners.tool_runner import resolve_tool_binary
from app.scanners.transport.pinned_http import create_pinned_client


def parse_httpx_jsonl(
    lines: list[str],
    context: AgentExecutionContext,
) -> list[AssetCandidate]:
    """Parse ProjectDiscovery httpx -json output into live_host & technology candidates."""
    candidates: list[AssetCandidate] = []
    seen_hosts: set[str] = set()
    seen_tech: set[tuple[str, str]] = set()

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue

        raw_url = obj.get("url")
        if not isinstance(raw_url, str) or not raw_url:
            continue
        probe_url = raw_url if raw_url.endswith("/") or urlsplit(raw_url).path else f"{raw_url}/"

        try:
            validate_target_in_scope(
                probe_url,
                context.authorized_value,
                context.target_type,
            )
        except ScopeValidationError:
            continue

        parsed = urlsplit(probe_url)
        hostname = (parsed.hostname or "").lower()
        if not hostname or hostname in seen_hosts:
            continue
        seen_hosts.add(hostname)

        techs = obj.get("tech") if isinstance(obj.get("tech"), list) else []
        meta: dict[str, object] = {
            "host": hostname,
            "scheme": parsed.scheme.lower(),
            "status_code": obj.get("status_code") or obj.get("status-code"),
            "title": obj.get("title"),
            "content_length": obj.get("content_length") or obj.get("content-length"),
            "webserver": obj.get("webserver"),
            "source": "httpx",
        }
        if techs:
            meta["technologies"] = techs

        candidates.append(
            AssetCandidate(
                value=probe_url,
                asset_type="live_host",
                metadata=meta,
            )
        )

        for tech in techs:
            if not isinstance(tech, str) or not tech.strip():
                continue
            key = (tech.strip().lower(), probe_url)
            if key in seen_tech:
                continue
            seen_tech.add(key)
            candidates.append(
                AssetCandidate(
                    value=tech.strip(),
                    asset_type="technology",
                    metadata={"url": probe_url, "source": "httpx"},
                )
            )

    return candidates


def _run_httpx_cli(
    hostnames: list[str],
    timeout_seconds: float,
    rate_limit: int,
    http_timeout: int,
) -> list[str] | None:
    httpx_bin = resolve_tool_binary("httpx")
    if not httpx_bin or not hostnames:
        return None

    cmd = [
        httpx_bin,
        "-silent",
        "-json",
        "-title",
        "-status-code",
        "-tech-detect",
        "-content-length",
        "-rl",
        str(max(1, rate_limit)),
        "-timeout",
        str(max(1, http_timeout)),
    ]
    try:
        proc = subprocess.run(
            cmd,
            input="\n".join(hostnames) + "\n",
            capture_output=True,
            text=True,
            timeout=float(max(10.0, min(timeout_seconds, 90.0))),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return proc.stdout.splitlines()


class LiveHostDiscoveryAgent:
    """Identify reachable HTTP/HTTPS hosts among in-scope assets."""

    agent_id = "A03"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        enable_external_tool: bool = True,
        httpx_runner: Callable[[list[str], float, int, int], list[str] | None] | None = None,
    ) -> None:
        self._custom_client = client_factory is not None
        self._client_factory = client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        self._enable_external_tool = enable_external_tool
        self._httpx_runner = httpx_runner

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

        # Preserve explicit scheme/port when scanning a URL target (e.g. https://host:4280/)
        explicit_url_probes: list[str] = []
        if context.target_type == "url":
            parsed_target = urlsplit(context.target)
            if parsed_target.port is not None and parsed_target.scheme in {"http", "https"}:
                explicit_url_probes.append(f"{parsed_target.scheme.lower()}://{parsed_target.netloc}/")

        # 1. Optional ProjectDiscovery httpx CLI probe when no custom client_factory is injected
        if self._enable_external_tool and not self._custom_client:
            rate_limit = int(context.metadata.get("requests_per_second") or 15)
            http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
            runner = self._httpx_runner or _run_httpx_cli
            httpx_targets = explicit_url_probes or hostnames
            httpx_lines = runner(
                httpx_targets,
                float(context.timeout_seconds),
                rate_limit,
                http_timeout,
            )
            if httpx_lines is not None:
                return AgentResult(
                    agent_id=self.agent_id,
                    success=True,
                    asset_candidates=tuple(parse_httpx_jsonl(httpx_lines, context)),
                )

        # 2. Pure-Python pinned_http fallback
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

                for probe_url in (
                    explicit_url_probes
                    if explicit_url_probes
                    else [f"{scheme}://{hostname}/" for scheme in ("https", "http")]
                ):
                    parsed_probe = urlsplit(probe_url)
                    scheme = parsed_probe.scheme
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled(
                            "Live host discovery was cancelled."
                        )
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
