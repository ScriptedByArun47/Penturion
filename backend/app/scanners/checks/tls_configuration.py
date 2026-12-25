"""A12 TLS Configuration Analysis agent with detailed handshake evidence."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import urlsplit

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import collect_target_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.dns_safety import DNSResolutionError, resolve_public_destination
from app.scanners.scope import ScopeValidationError, is_prohibited_ip, normalize_hostname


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


class TLSConfigurationAgent:
    """Analyze TLS protocol version and certificate expiry on HTTPS hosts."""

    agent_id = "A12"

    def __init__(self, inspector: TLSInspector | None = None) -> None:
        self._inspector = inspector or DefaultTLSInspector()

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
            per_host_timeout = min(10.0, float(context.timeout_seconds))
            now = datetime.now(timezone.utc)

            for hostname, port, url in https_hosts:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "TLS configuration analysis was cancelled."
                    )

                if not context.request_limiter.acquire(hostname, timeout=per_host_timeout):
                    continue

                try:
                    info = self._inspector.inspect(hostname, port, per_host_timeout)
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
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"TLS configuration analysis failed: {exc}",
            )
