"""A01 Subdomain Discovery agent (Subfinder + crt.sh passive fallback)."""

from __future__ import annotations

import os
import shutil
import subprocess
from threading import Event
from typing import Callable, Protocol

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import (
    ScopeValidationError,
    host_matches_domain,
    normalize_hostname,
    validate_target_in_scope,
)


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


def run_subfinder(root_domain: str, timeout_seconds: int) -> list[str] | None:
    """Run subfinder -silent if installed on PATH; return None to fall back."""
    if os.getenv("PENTURION_DISABLE_EXTERNAL_TOOLS") == "1":
        return None
    subfinder_bin = shutil.which("subfinder")
    if not subfinder_bin:
        return None

    timeout_val = max(10, min(int(timeout_seconds), 90))
    cmd = [
        subfinder_bin,
        "-silent",
        "-d",
        root_domain,
        "-timeout",
        str(timeout_val),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=float(timeout_val + 5),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    if proc.returncode != 0:
        return None

    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


class SubdomainDiscoveryAgent:
    """Discover in-scope subdomains via Subfinder (when available) and crt.sh fallback."""

    agent_id = "A01"

    def __init__(
        self,
        provider: SubdomainDiscoveryProvider,
        enable_external_tool: bool = True,
        subfinder_runner: Callable[[str, int], list[str] | None] | None = None,
    ):
        self.provider = provider
        self._enable_external_tool = enable_external_tool
        self._subfinder_runner = subfinder_runner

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

            subfinder_hosts: list[str] | None = None
            if self._enable_external_tool:
                runner = self._subfinder_runner or run_subfinder
                subfinder_hosts = runner(root_domain, context.timeout_seconds)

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
                if subfinder_hosts is None:
                    raise

            if context.cancel_event.is_set():
                raise AgentExecutionCancelled(
                    "Subdomain discovery was cancelled."
                )

            discovered = [*(subfinder_hosts or ()), *provider_hosts]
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
