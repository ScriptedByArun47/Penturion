"""A04 Port Scanning agent (Naabu/Nmap + expanded Python socket fallback)."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Callable, Protocol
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
from app.scanners.tool_runner import resolve_tool_binary


DEFAULT_WEB_PORTS: tuple[tuple[int, str], ...] = (
    (21, "ftp"),
    (22, "ssh"),
    (25, "smtp"),
    (80, "http"),
    (443, "https"),
    (3306, "mysql"),
    (5432, "postgresql"),
    (6379, "redis"),
    (8000, "http-alt"),
    (8080, "http-alt"),
    (8443, "https-alt"),
    (27017, "mongodb"),
)


class PortProber(Protocol):
    def is_open(self, ip_address: str, port: int, timeout: float) -> bool:
        ...


class SocketPortProber:
    """TCP connect probe and lightweight banner grabber against a public IP."""

    def is_open(self, ip_address: str, port: int, timeout: float) -> bool:
        try:
            with socket.create_connection((ip_address, port), timeout=timeout):
                return True
        except OSError:
            return False

    def grab_banner(self, ip_address: str, port: int, timeout: float) -> str | None:
        """Attempt non-intrusive service banner capture on an open TCP port."""
        probe_timeout = min(timeout, 2.0)
        try:
            with socket.create_connection((ip_address, port), timeout=probe_timeout) as sock:
                sock.settimeout(probe_timeout)
                if port in (80, 8000, 8080):
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                elif port == 6379:
                    sock.sendall(b"PING\r\n")
                elif port not in (21, 22, 25):
                    return None

                raw = sock.recv(512)
                if not raw:
                    return None
                text = raw.decode("utf-8", errors="replace")
                if port in (80, 8000, 8080):
                    for line in text.splitlines():
                        if line.lower().startswith("server:"):
                            return line.split(":", 1)[1].strip()[:160] or None
                    return None
                first_line = text.splitlines()[0].strip()
                return first_line[:160] or None
        except OSError:
            return None


def parse_naabu_jsonl(
    lines: list[str],
    hostname: str,
    target_ip: str,
) -> list[AssetCandidate]:
    """Parse Naabu -json output lines into open_port AssetCandidates."""
    candidates: list[AssetCandidate] = []
    seen: set[int] = set()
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
        port = obj.get("port")
        if not isinstance(port, int) or port <= 0 or port in seen:
            continue
        seen.add(port)
        candidates.append(
            AssetCandidate(
                value=f"{hostname}:{port}",
                asset_type="open_port",
                metadata={
                    "host": hostname,
                    "ip": target_ip,
                    "port": port,
                    "service": obj.get("protocol") or "tcp",
                    "source": "naabu",
                },
            )
        )
    return candidates


def parse_nmap_xml(
    xml_text: str,
    hostname: str,
    target_ip: str,
) -> list[AssetCandidate]:
    """Parse Nmap -oX output into open_port and service AssetCandidates."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    candidates: list[AssetCandidate] = []
    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue
        port_id = port_el.get("portid")
        if not port_id or not port_id.isdigit():
            continue
        port = int(port_id)

        svc_el = port_el.find("service")
        svc_name = (svc_el.get("name") if svc_el is not None else None) or "tcp"
        product = svc_el.get("product") if svc_el is not None else None
        version = svc_el.get("version") if svc_el is not None else None

        candidates.append(
            AssetCandidate(
                value=f"{hostname}:{port}",
                asset_type="open_port",
                metadata={
                    "host": hostname,
                    "ip": target_ip,
                    "port": port,
                    "service": svc_name,
                    "product": product,
                    "version": version,
                    "source": "nmap",
                },
            )
        )
        if product:
            banner = f"{product}/{version}" if version else product
            candidates.append(
                AssetCandidate(
                    value=banner,
                    asset_type="service",
                    metadata={
                        "url": f"{hostname}:{port}",
                        "port": port,
                        "source": "nmap",
                    },
                )
            )
    return candidates


def _run_naabu(target_ip: str, timeout_seconds: float) -> list[str] | None:
    naabu_bin = resolve_tool_binary("naabu")
    if not naabu_bin:
        return None
    cmd = [
        naabu_bin,
        "-silent",
        "-json",
        "-host",
        target_ip,
        "-top-ports",
        "100",
        "-rate",
        "50",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(10.0, min(timeout_seconds, 60.0)),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.splitlines()


def _run_nmap(target_ip: str, timeout_seconds: float) -> str | None:
    nmap_bin = resolve_tool_binary("nmap")
    if not nmap_bin:
        return None
    cmd = [
        nmap_bin,
        "-sV",
        "-Pn",
        "--top-ports",
        "50",
        "-T4",
        "-oX",
        "-",
        target_ip,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(10.0, min(timeout_seconds, 60.0)),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return proc.stdout


class PortScanningAgent:
    """Identify open TCP ports on authorized, DNS-validated public hosts."""

    agent_id = "A04"

    def __init__(
        self,
        prober: PortProber | None = None,
        ports: tuple[tuple[int, str], ...] = DEFAULT_WEB_PORTS,
        enable_external_tool: bool = True,
        naabu_runner: Callable[[str, float], list[str] | None] | None = None,
        nmap_runner: Callable[[str, float], str | None] | None = None,
    ) -> None:
        self._custom_prober = prober is not None
        self._prober = prober or SocketPortProber()
        self._ports = ports
        self._enable_external_tool = enable_external_tool
        self._naabu_runner = naabu_runner
        self._nmap_runner = nmap_runner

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

                ip_str = str(target_ip)

                # Try Naabu / Nmap first when no custom prober is injected
                if self._enable_external_tool and not self._custom_prober:
                    remaining = max(1.0, deadline - time.monotonic())
                    naabu_lines = (self._naabu_runner or _run_naabu)(ip_str, remaining)
                    if naabu_lines is not None:
                        candidates.extend(parse_naabu_jsonl(naabu_lines, hostname, ip_str))
                        continue

                    nmap_xml = (self._nmap_runner or _run_nmap)(ip_str, remaining)
                    if nmap_xml is not None:
                        candidates.extend(parse_nmap_xml(nmap_xml, hostname, ip_str))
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
                        if self._prober.is_open(ip_str, port, per_probe_timeout):
                            candidates.append(
                                AssetCandidate(
                                    value=f"{hostname}:{port}",
                                    asset_type="open_port",
                                    metadata={
                                        "host": hostname,
                                        "ip": ip_str,
                                        "port": port,
                                        "service": service,
                                    },
                                )
                            )
                            grabber = getattr(self._prober, "grab_banner", None)
                            if callable(grabber):
                                banner = grabber(ip_str, port, per_probe_timeout)
                                if isinstance(banner, str) and banner.strip():
                                    candidates.append(
                                        AssetCandidate(
                                            value=banner.strip(),
                                            asset_type="service",
                                            metadata={
                                                "url": f"{hostname}:{port}",
                                                "port": port,
                                                "source": "python_banner",
                                            },
                                        )
                                    )
                    finally:
                        context.request_limiter.release(hostname)

            # Emit live_host candidates for non-standard HTTP/HTTPS ports so A05 crawls them.
            extra_live_hosts: list[AssetCandidate] = []
            seen_live: set[str] = set()
            for cand in candidates:
                if cand.asset_type != "open_port":
                    continue
                port = cand.metadata.get("port")
                host = cand.metadata.get("host")
                svc = str(cand.metadata.get("service") or "").lower()
                if not isinstance(port, int) or not isinstance(host, str):
                    continue
                if port in {80, 443}:
                    continue
                if port in {8000, 8080, 8443} or "http" in svc:
                    scheme = "https" if port == 8443 or "https" in svc else "http"
                    url_val = f"{scheme}://{host}:{port}/"
                    if url_val not in seen_live:
                        seen_live.add(url_val)
                        extra_live_hosts.append(
                            AssetCandidate(
                                value=url_val,
                                asset_type="live_host",
                                metadata={"host": host, "port": port, "scheme": scheme, "source": "A04"},
                            )
                        )
            candidates.extend(extra_live_hosts)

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
