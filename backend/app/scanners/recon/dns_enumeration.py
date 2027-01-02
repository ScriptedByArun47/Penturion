"""A02 DNS enumeration agent (dnsx + dnspython + dangling CNAME & SPF checks)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path
from threading import Event
from typing import Callable, Protocol
from urllib.parse import urlsplit

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult, DNSRecordCandidate
from app.scanners.base import ScanFinding
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.dns_provider import (
    DNSRecordData,
    DNSRecordProvider,
)
from app.scanners.scope import (
    ScopeValidationError,
    host_matches_domain,
    normalize_hostname,
)
from app.scanners.tool_runner import resolve_tool_binary
from app.services.telemetry_service import record_tool_output


_TAKEOVER_CNAME_SUFFIXES: tuple[tuple[str, str], ...] = (
    (".github.io", "GitHub Pages"),
    (".herokuapp.com", "Heroku"),
    (".s3.amazonaws.com", "AWS S3"),
    (".s3-website", "AWS S3 Website"),
    (".azurewebsites.net", "Azure App Service"),
    (".cloudapp.azure.com", "Azure CloudApp"),
    (".pantheonsite.io", "Pantheon"),
    (".zendesk.com", "Zendesk"),
    (".myshopify.com", "Shopify"),
    (".fastly.net", "Fastly"),
)


class DNSProvider(Protocol):
    def collect(
        self,
        *,
        hostname: str,
        timeout_seconds: int,
        cancel_event: Event,
    ) -> list[DNSRecordData]:
        ...


def parse_dnsx_jsonl(lines: list[str], hostname: str) -> list[DNSRecordData]:
    """Parse dnsx -json output lines into DNSRecordData records."""
    records: list[DNSRecordData] = []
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
        host = str(obj.get("host") or hostname).lower().rstrip(".")
        ttl = obj.get("ttl") if isinstance(obj.get("ttl"), int) else 300

        for rtype, key in (("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname"), ("MX", "mx"), ("TXT", "txt"), ("NS", "ns")):
            vals = obj.get(key)
            if isinstance(vals, list):
                for v in vals:
                    if isinstance(v, str) and v.strip():
                        records.append(
                            DNSRecordData(
                                record_name=host,
                                record_type=rtype,
                                value=v.strip(),
                                ttl=ttl,
                            )
                        )
    return records


def _run_dnsx(hostname: str, timeout_seconds: int) -> list[DNSRecordData] | None:
    dnsx_bin = resolve_tool_binary("dnsx")
    if not dnsx_bin:
        return None
    cmd = [
        dnsx_bin,
        "-silent",
        "-json",
        "-a",
        "-aaaa",
        "-cname",
        "-mx",
        "-txt",
        "-ns",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=f"{hostname}\n",
            capture_output=True,
            text=True,
            timeout=float(max(5, min(int(timeout_seconds), 30))),
            check=False,
        )
        record_tool_output(
            f"$ {' '.join(cmd)} (host={hostname})\nreturncode={proc.returncode}\n{(getattr(proc, 'stdout', None) or '')[:1000]}"
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return parse_dnsx_jsonl(proc.stdout.splitlines(), hostname)


def _run_subzy(hostname: str, timeout_seconds: int) -> bool:
    """Run subzy to verify subdomain takeover if installed; returns True if vulnerable."""
    subzy_bin = resolve_tool_binary("subzy")
    if not subzy_bin:
        return False
    with tempfile.TemporaryDirectory(prefix="penturion-subzy-") as tmpdir:
        targets_file = Path(tmpdir) / "targets.txt"
        targets_file.write_text(f"{hostname}\n", encoding="utf-8")
        cmd = [subzy_bin, "run", "--targets", str(targets_file), "--hide_fails"]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=float(max(5, min(int(timeout_seconds), 30))),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        out = (proc.stdout or "").lower()
        return "vulnerable" in out and hostname.lower() in out


class DNSEnumerationAgent:
    """Collect DNS records (dnsx + dnspython) and detect dangling CNAME / SPF issues."""

    agent_id = "A02"

    def __init__(
        self,
        provider: DNSProvider | None = None,
        enable_external_tool: bool = True,
        dnsx_runner: Callable[[str, int], list[DNSRecordData] | None] | None = None,
        subzy_runner: Callable[[str, int], bool] | None = None,
    ):
        self._custom_provider = provider is not None
        self.provider = provider or DNSRecordProvider()
        self._enable_external_tool = enable_external_tool
        self._dnsx_runner = dnsx_runner
        self._subzy_runner = subzy_runner

    def _analyze_records(
        self,
        hostname: str,
        records: list[DNSRecordData],
        remaining_seconds: int,
    ) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        has_ip = any(r.record_type.upper() in {"A", "AAAA"} for r in records)

        for r in records:
            rtype = r.record_type.upper()
            val_lower = r.value.lower().rstrip(".")

            if rtype == "CNAME" and not has_ip:
                for suffix, service_name in _TAKEOVER_CNAME_SUFFIXES:
                    if val_lower.endswith(suffix) or suffix in val_lower:
                        verified = False
                        if self._enable_external_tool:
                            verified = (self._subzy_runner or _run_subzy)(
                                hostname, remaining_seconds
                            )
                        findings.append(
                            ScanFinding(
                                title=f"Potential subdomain takeover via dangling CNAME ({service_name})",
                                severity="high" if verified else "medium",
                                description=(
                                    f"{hostname} has a CNAME pointing to {r.value} ({service_name}) "
                                    "without an A/AAAA resolution."
                                ),
                                evidence={
                                    "hostname": hostname,
                                    "cname": r.value,
                                    "service": service_name,
                                    "verified_by_subzy": verified,
                                    "confidence": "high" if verified else "medium",
                                },
                                remediation=(
                                    f"Remove the stale CNAME record for {hostname} or claim the "
                                    f"target resource on {service_name}."
                                ),
                            )
                        )
                        break

            if rtype == "TXT" and "v=spf1" in val_lower:
                if "+all" in val_lower:
                    findings.append(
                        ScanFinding(
                            title="Permissive SPF record (+all) allows arbitrary senders",
                            severity="medium",
                            description=(
                                f"The SPF TXT record for {hostname} ends with '+all', "
                                "permitting any host to send email on behalf of the domain."
                            ),
                            evidence={
                                "hostname": hostname,
                                "record": r.value,
                                "confidence": "high",
                            },
                            remediation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail).",
                        )
                    )

        return findings

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.target_type not in {"domain", "url"}:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error="A02 requires an authorized domain or URL target.",
            )

        try:
            if context.target_type == "url":
                parsed_auth = urlsplit(context.authorized_value)
                parsed_tgt = urlsplit(context.target)
                root_domain = normalize_hostname(parsed_auth.hostname or context.authorized_value)
                target = normalize_hostname(parsed_tgt.hostname or context.target)
            else:
                root_domain = normalize_hostname(context.authorized_value)
                target = normalize_hostname(context.target)

            if not host_matches_domain(target, root_domain):
                return AgentResult(
                    agent_id=self.agent_id,
                    success=False,
                    error="A02 target does not match the authorized root domain.",
                )

            deadline = time.monotonic() + context.timeout_seconds
            results: list[DNSRecordCandidate] = []
            findings: list[ScanFinding] = []
            hosts_to_query: list[tuple[str, str]] = []
            seen_hosts: set[str] = set()

            for asset in context.discovered_assets:
                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type not in {"subdomain", "domain"}:
                    continue
                try:
                    hostname = normalize_hostname(asset.value)
                except (ScopeValidationError, ValueError):
                    continue
                if not host_matches_domain(hostname, root_domain):
                    continue
                if hostname not in seen_hosts:
                    seen_hosts.add(hostname)
                    hosts_to_query.append((hostname, asset.asset_id or ""))

            # Fallback to the target/root domain only if A01 produced no subdomain hosts.
            if not hosts_to_query and target not in seen_hosts:
                seen_hosts.add(target)
                hosts_to_query.append((target, ""))

            for hostname, asset_id in hosts_to_query:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "DNS enumeration was cancelled."
                    )

                remaining = int(deadline - time.monotonic())

                if remaining <= 0:
                    return AgentResult(
                        agent_id=self.agent_id,
                        success=False,
                        error="DNS enumeration exceeded its timeout.",
                    )

                records: list[DNSRecordData] | None = None
                if self._enable_external_tool and not self._custom_provider:
                    records = (self._dnsx_runner or _run_dnsx)(hostname, remaining)

                if records is None:
                    records = self.provider.collect(
                        hostname=hostname,
                        timeout_seconds=remaining,
                        cancel_event=context.cancel_event,
                    )

                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "DNS enumeration was cancelled."
                    )

                for record in records:
                    results.append(
                        DNSRecordCandidate(
                            asset_id=asset_id,
                            record_name=record.record_name,
                            record_type=record.record_type,
                            value=record.value,
                            ttl=record.ttl,
                            priority=record.priority,
                        )
                    )

                findings.extend(self._analyze_records(hostname, records, remaining))

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
                dns_records=tuple(results),
                metadata={
                    "hosts_queried": [h for h, _ in hosts_to_query],
                    "dns_records_count": len(results),
                    "status": "completed" if (results or findings) else "no_results",
                    "status_reason": (
                        f"Collected {len(results)} DNS records across {len(hosts_to_query)} host(s)"
                        if results
                        else f"Queried {len(hosts_to_query)} host(s); 0 DNS records returned"
                    ),
                },
            )

        except AgentExecutionCancelled:
            raise

        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"DNS enumeration failed: {exc}",
            )
