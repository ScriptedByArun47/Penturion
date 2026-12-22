"""A04 Port Scanning agent."""

from __future__ import annotations

import ipaddress
import socket
import time
from typing import Protocol
from urllib.parse import urlsplit

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.dns_safety import DNSResolutionError, resolve_public_destination
from app.scanners.scope import (
    ScopeValidationError,
    host_matches_domain,
    is_prohibited_ip,
    normalize_hostname,
)


DEFAULT_WEB_PORTS: tuple[tuple[int, str], ...] = (
    (80, "http"),
    (443, "https"),
    (8080, "http-alt"),
    (8443, "https-alt"),
)


class PortProber(Protocol):
    def is_open(self, ip_address: str, port: int, timeout: float) -> bool:
        ...


class SocketPortProber:
    """TCP connect probe against a validated public IP literal."""

    def is_open(self, ip_address: str, port: int, timeout: float) -> bool:
        try:
            with socket.create_connection((ip_address, port), timeout=timeout):
                return True
        except OSError:
            return False


class PortScanningAgent:
    """Identify open TCP ports on authorized, DNS-validated public hosts."""

    agent_id = "A04"

    def __init__(
        self,
        prober: PortProber | None = None,
        ports: tuple[tuple[int, str], ...] = DEFAULT_WEB_PORTS,
    ) -> None:
        self._prober = prober or SocketPortProber()
        self._ports = ports

    def _collect_hosts(self, context: AgentExecutionContext) -> list[str]:
        hosts: list[str] = []
        seen: set[str] = set()

        def add_host(raw: str) -> None:
            try:
                normalized = normalize_hostname(raw)
            except (ScopeValidationError, ValueError):
                return
            if normalized not in seen:
                seen.add(normalized)
                hosts.append(normalized)

        for asset in context.discovered_assets:
            if asset.scope_status not in (None, "in_scope"):
                continue
            if asset.asset_type in {"subdomain", "domain"}:
                add_host(asset.value)
            elif asset.asset_type in {"live_host", "url"}:
                parsed = urlsplit(asset.value)
                if parsed.hostname:
                    add_host(parsed.hostname)

        if not hosts:
            if context.target_type == "domain":
                add_host(context.authorized_value)
            elif context.target_type == "url":
                parsed = urlsplit(context.target)
                if parsed.hostname:
                    add_host(parsed.hostname)

        return hosts

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Port scanning was cancelled.")

        try:
            hosts = self._collect_hosts(context)
            deadline = time.monotonic() + context.timeout_seconds
            per_probe_timeout = min(3.0, float(context.timeout_seconds))
            candidates: list[AssetCandidate] = []

            for hostname in hosts:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("Port scanning was cancelled.")

                if context.target_type == "domain":
                    root = normalize_hostname(context.authorized_value)
                    if not host_matches_domain(hostname, root):
                        continue

                try:
                    destination = resolve_public_destination(hostname)
                    if not destination.addresses:
                        continue
                    target_ip = ipaddress.ip_address(str(destination.addresses[0]))
                    if is_prohibited_ip(target_ip):
                        continue
                except (DNSResolutionError, ScopeValidationError, ValueError):
                    continue

                for port, service in self._ports:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("Port scanning was cancelled.")
                    if time.monotonic() >= deadline:
                        return AgentResult(
                            agent_id=self.agent_id,
                            success=False,
                            error="Port scanning exceeded its timeout.",
                        )

                    if not context.request_limiter.acquire(hostname, timeout=per_probe_timeout):
                        continue
                    try:
                        if self._prober.is_open(str(target_ip), port, per_probe_timeout):
                            candidates.append(
                                AssetCandidate(
                                    value=f"{hostname}:{port}",
                                    asset_type="open_port",
                                    metadata={
                                        "host": hostname,
                                        "ip": str(target_ip),
                                        "port": port,
                                        "service": service,
                                    },
                                )
                            )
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
                error=f"Port scanning failed: {exc}",
            )
