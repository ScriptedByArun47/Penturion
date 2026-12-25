"""A01 Subdomain Discovery agent (Subfinder, Assetfinder, Amass, gau/waybackurls + crt.sh)."""

from __future__ import annotations

import subprocess
from threading import Event
from typing import Callable, Protocol
from urllib.parse import urlsplit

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


class SubdomainDiscoveryProvider(Protocol):
    def discover(
        self,
        *,
        root_domain: str,
        timeout_seconds: int,
        cancel_event: Event,
    ) -> list[str]:
        """Return passively discovered hostnames."""
        ...


def _run_lines(cmd: list[str], timeout_seconds: int) -> list[str] | None:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=float(max(10, min(int(timeout_seconds), 90)) + 5),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def run_subfinder(root_domain: str, timeout_seconds: int) -> list[str] | None:
    """Run subfinder -silent if installed; return None when unavailable."""
    binary = resolve_tool_binary("subfinder")
    if not binary:
        return None
    t_val = max(10, min(int(timeout_seconds), 90))
    return _run_lines([binary, "-silent", "-d", root_domain, "-timeout", str(t_val)], t_val)


def run_assetfinder(root_domain: str, timeout_seconds: int) -> list[str] | None:
    """Run assetfinder --subs-only if installed; return None when unavailable."""
    binary = resolve_tool_binary("assetfinder")
    if not binary:
        return None
    return _run_lines([binary, "--subs-only", root_domain], timeout_seconds)


def run_amass(root_domain: str, timeout_seconds: int) -> list[str] | None:
    """Run amass enum -passive if installed; return None when unavailable."""
    binary = resolve_tool_binary("amass")
    if not binary:
        return None
    return _run_lines([binary, "enum", "-passive", "-d", root_domain], timeout_seconds)


def run_archive_subdomains(root_domain: str, timeout_seconds: int) -> list[str] | None:
    """Extract subdomains from historical archive URLs via gau or waybackurls."""
    gau_bin = resolve_tool_binary("gau")
    wayback_bin = resolve_tool_binary("waybackurls") if not gau_bin else None

    lines: list[str] | None = None
    if gau_bin:
        lines = _run_lines([gau_bin, "--subs", root_domain], timeout_seconds)
    elif wayback_bin:
        lines = _run_lines([wayback_bin, root_domain], timeout_seconds)

    if lines is None:
        return None

    hosts: list[str] = []
    for raw_url in lines:
        if "://" in raw_url:
            host = urlsplit(raw_url).hostname
            if host:
                hosts.append(host)
        else:
            hosts.append(raw_url)
    return hosts


class SubdomainDiscoveryAgent:
    """Discover in-scope subdomains via passive CLI tools and crt.sh fallback."""

    agent_id = "A01"

    def __init__(
        self,
        provider: SubdomainDiscoveryProvider,
        enable_external_tool: bool = True,
        subfinder_runner: Callable[[str, int], list[str] | None] | None = None,
        extra_tool_runners: tuple[Callable[[str, int], list[str] | None], ...] | None = None,
    ):
        self.provider = provider
        self._enable_external_tool = enable_external_tool
        self._subfinder_runner = subfinder_runner
        self._extra_tool_runners = extra_tool_runners

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.target_type != "domain":
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error="A01 requires an authorized domain target.",
            )

        try:
            validate_target_in_scope(
                f"https://{context.target}",
                context.authorized_value,
                context.target_type,
            )
            root_domain = normalize_hostname(context.authorized_value)

            if context.cancel_event.is_set():
                raise AgentExecutionCancelled(
                    "Subdomain discovery was cancelled."
                )

            external_hosts: list[str] = []
            any_external_succeeded = False

            if self._enable_external_tool:
                runners: list[Callable[[str, int], list[str] | None]] = [
                    self._subfinder_runner or run_subfinder,
                ]
                if self._extra_tool_runners is not None:
                    runners.extend(self._extra_tool_runners)
                elif self._subfinder_runner is None:
                    runners.extend([run_assetfinder, run_amass, run_archive_subdomains])

                for runner in runners:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("Subdomain discovery was cancelled.")
                    hits = runner(root_domain, context.timeout_seconds)
                    if hits is not None:
                        any_external_succeeded = True
                        external_hosts.extend(hits)

            if context.cancel_event.is_set():
                raise AgentExecutionCancelled(
                    "Subdomain discovery was cancelled."
                )

            provider_hosts: list[str] = []
            try:
                provider_hosts = self.provider.discover(
                    root_domain=root_domain,
                    timeout_seconds=context.timeout_seconds,
                    cancel_event=context.cancel_event,
                )
            except AgentExecutionCancelled:
                raise
            except Exception:
                if not any_external_succeeded:
                    raise

            if context.cancel_event.is_set():
                raise AgentExecutionCancelled(
                    "Subdomain discovery was cancelled."
                )

            discovered = [*external_hosts, *provider_hosts]
            candidates = set()

            for hostname in discovered:
                if not isinstance(hostname, str):
                    continue

                try:
                    normalized = normalize_hostname(hostname)
                except (ScopeValidationError, ValueError):
                    continue

                if normalized == root_domain:
                    continue

                if not host_matches_domain(normalized, root_domain):
                    continue

                candidates.add(normalized)

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                asset_candidates=tuple(
                    AssetCandidate(value, "subdomain")
                    for value in sorted(candidates)
                ),
            )

        except AgentExecutionCancelled:
            raise

        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Subdomain discovery failed: {exc}",
            )
