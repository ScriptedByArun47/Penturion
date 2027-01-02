"""A12 TLS Configuration Analysis agent with detailed handshake evidence."""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Protocol
from urllib.parse import urlsplit

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.dns_safety import DNSResolutionError, resolve_public_destination
from app.scanners.scope import ScopeValidationError, is_prohibited_ip, normalize_hostname
from app.scanners.tool_runner import resolve_tool_binary


DEPRECATED_TLS_VERSIONS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "MD5", "NULL", "EXPORT", "ANON")
EXPIRY_WARNING_DAYS = 30


@dataclass(frozen=True)
class TLSProbeInfo:
    """Normalized TLS handshake metadata for a host."""

    protocol_version: str
    cipher_name: str | None
    not_after: datetime | None


class TLSInspector(Protocol):
    def inspect(self, hostname: str, port: int, timeout: float) -> TLSProbeInfo:
        ...


class DefaultTLSInspector:
    """Connect to a DNS-validated public IP with SNI preserved."""

    def inspect(self, hostname: str, port: int, timeout: float) -> TLSProbeInfo:
        normalized = normalize_hostname(hostname)
        destination = resolve_public_destination(normalized)
        if not destination.addresses:
            raise DNSResolutionError("No public IP addresses resolved")

        target_ip = ipaddress.ip_address(str(destination.addresses[0]))
        if is_prohibited_ip(target_ip):
            raise ScopeValidationError("Prohibited IP address")

        context = ssl.create_default_context()
        with socket.create_connection((str(target_ip), port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=normalized) as ssock:
                cert = ssock.getpeercert() or {}
                not_after_raw = cert.get("notAfter")
                not_after = None
                if isinstance(not_after_raw, str):
                    not_after = datetime.strptime(
                        not_after_raw, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)
                cipher = ssock.cipher()
                return TLSProbeInfo(
                    protocol_version=ssock.version() or "unknown",
                    cipher_name=cipher[0] if cipher else None,
                    not_after=not_after,
                )


_TESTSSL_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "WARN": "low",
}


def parse_testssl_json(raw_json: str, url: str, hostname: str, port: int) -> list[ScanFinding]:
    """Parse testssl.sh --jsonfile output into ScanFindings for weak protocols/ciphers/TLS bugs."""
    try:
        items = json.loads(raw_json)
    except ValueError:
        return []
    if not isinstance(items, list):
        return []

    findings: list[ScanFinding] = []
    seen_ids: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_sev = str(item.get("severity") or "").upper()
        if raw_sev not in _TESTSSL_SEVERITY_MAP:
            continue
        check_id = str(item.get("id") or "tls_issue")
        if check_id in seen_ids:
            continue
        seen_ids.add(check_id)
        finding_text = str(item.get("finding") or check_id)
        findings.append(
            ScanFinding(
                title=f"TLS configuration issue: {check_id}",
                severity=_TESTSSL_SEVERITY_MAP[raw_sev],
                description=finding_text,
                evidence={
                    "source": "testssl.sh",
                    "url": url,
                    "hostname": hostname,
                    "port": port,
                    "check_id": check_id,
                    "finding": finding_text,
                    "cve": item.get("cve"),
                    "confidence": "high",
                },
                remediation=(
                    "Disable deprecated TLS/SSL protocols and weak cipher suites, "
                    "and enforce TLS 1.2+ with AEAD ciphers."
                ),
            )
        )
    return findings


def _run_testssl(hostname: str, port: int, timeout_seconds: float) -> str | None:
    binary = resolve_tool_binary("testssl.sh") or resolve_tool_binary("testssl")
    if not binary:
        return None
    with tempfile.TemporaryDirectory(prefix="penturion-testssl-") as tmpdir:
        out_path = Path(tmpdir) / "testssl.json"
        cmd = [
            binary,
            "--quiet",
            "--warnings",
            "off",
            "--jsonfile",
            str(out_path),
            f"{hostname}:{port}",
        ]
        try:
            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=float(max(15.0, min(timeout_seconds, 90.0))),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if not out_path.is_file():
            return None
        try:
            return out_path.read_text(encoding="utf-8")
        except OSError:
            return None


class TLSConfigurationAgent:
    """Analyze TLS protocol version and certificate expiry on HTTPS hosts."""

    agent_id = "A12"

    def __init__(
        self,
        inspector: TLSInspector | None = None,
        enable_external_tool: bool = True,
        testssl_runner: Callable[[str, int, float], str | None] | None = None,
    ) -> None:
        self._custom_inspector = inspector is not None
        self._inspector = inspector or DefaultTLSInspector()
        self._enable_external_tool = enable_external_tool
        self._testssl_runner = testssl_runner

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("TLS configuration analysis was cancelled.")

        try:
            urls = collect_target_urls(context)
            https_hosts: list[tuple[str, int, str]] = []
            seen: set[tuple[str, int]] = set()

            for url in urls:
                parsed = urlsplit(url)
                if parsed.scheme.lower() != "https" or not parsed.hostname:
                    continue
                port = parsed.port or 443
                key = (parsed.hostname.lower(), port)
                if key not in seen:
                    seen.add(key)
                    https_hosts.append((parsed.hostname.lower(), port, url))

            findings: list[ScanFinding] = []
            inspected_infos: dict[tuple[str, int], TLSProbeInfo] = {}
            per_host_timeout = min(10.0, float(context.timeout_seconds))
            now = datetime.now(timezone.utc)

            for hostname, port, url in https_hosts:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "TLS configuration analysis was cancelled."
                    )

                if not context.request_limiter.acquire(hostname, timeout=per_host_timeout):
                    continue

                info: TLSProbeInfo | None = None
                try:
                    if self._enable_external_tool and not self._custom_inspector:
                        raw_ts = (self._testssl_runner or _run_testssl)(
                            hostname,
                            port,
                            float(context.timeout_seconds),
                        )
                        if raw_ts:
                            findings.extend(parse_testssl_json(raw_ts, url, hostname, port))
                            continue

                    info = self._inspector.inspect(hostname, port, per_host_timeout)
                    inspected_infos[(hostname, port)] = info
                except (OSError, ssl.SSLError, DNSResolutionError, ScopeValidationError):
                    continue
                finally:
                    context.request_limiter.release(hostname)

                if info.protocol_version in DEPRECATED_TLS_VERSIONS:
                    findings.append(
                        ScanFinding(
                            title="Deprecated TLS protocol version negotiated",
                            severity="medium",
                            description=(
                                f"The server negotiated {info.protocol_version}, "
                                "which is deprecated and insecure."
                            ),
                            evidence={
                                "url": url,
                                "hostname": hostname,
                                "port": port,
                                "protocol_version": info.protocol_version,
                                "cipher": info.cipher_name,
                                "confidence": "high",
                            },
                            remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                        )
                    )

                if info.cipher_name:
                    upper_cipher = info.cipher_name.upper()
                    matched_weak = [tok for tok in WEAK_CIPHER_TOKENS if tok in upper_cipher]
                    if matched_weak:
                        findings.append(
                            ScanFinding(
                                title="Weak TLS cipher suite negotiated",
                                severity="medium",
                                description=(
                                    f"The server negotiated cipher suite {info.cipher_name}, "
                                    f"which uses weak or deprecated cryptography ({', '.join(matched_weak)})."
                                ),
                                evidence={
                                    "url": url,
                                    "hostname": hostname,
                                    "port": port,
                                    "protocol_version": info.protocol_version,
                                    "cipher": info.cipher_name,
                                    "weak_indicators": matched_weak,
                                    "confidence": "high",
                                },
                                remediation=(
                                    "Disable legacy cipher suites (RC4, 3DES, DES, MD5, NULL, EXPORT) "
                                    "and prefer AEAD suites (AES-GCM, ChaCha20-Poly1305)."
                                ),
                            )
                        )

                if info.not_after is not None:
                    remaining_days = (info.not_after - now).days
                    if remaining_days < 0:
                        findings.append(
                            ScanFinding(
                                title="TLS certificate has expired",
                                severity="high",
                                description="The server TLS certificate is expired.",
                                evidence={
                                    "url": url,
                                    "hostname": hostname,
                                    "port": port,
                                    "not_after": info.not_after.isoformat(),
                                    "days_expired": abs(remaining_days),
                                    "confidence": "high",
                                },
                                remediation="Renew and deploy a valid TLS certificate.",
                            )
                        )
                    elif remaining_days <= EXPIRY_WARNING_DAYS:
                        findings.append(
                            ScanFinding(
                                title="TLS certificate expiring soon",
                                severity="low",
                                description=(
                                    f"The TLS certificate expires in {remaining_days} days."
                                ),
                                evidence={
                                    "url": url,
                                    "hostname": hostname,
                                    "port": port,
                                    "not_after": info.not_after.isoformat(),
                                    "days_remaining": remaining_days,
                                    "confidence": "high",
                                },
                                remediation="Schedule certificate renewal before expiration.",
                            )
                        )

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
                metadata={
                    "tls_certificates": [
                        {
                            "hostname": hostname,
                            "port": port,
                            "protocol_version": info.protocol_version,
                            "cipher": info.cipher_name,
                            "not_after": info.not_after.isoformat() if info.not_after else None,
                        }
                        for (hostname, port), info in inspected_infos.items()
                    ]
                    if "inspected_infos" in locals()
                    else [],
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"TLS configuration analysis failed: {exc}",
            )
