"""Orchestrator wiring A01-A16 agents into dependency-ordered execution."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Mapping

from app.scanners.agent_context import (
    AgentExecutionContext,
    DiscoveredAsset,
)
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks.active_parameter_analysis import ActiveParameterAnalysisAgent
from app.scanners.checks.cookie_security import CookieSecurityAgent
from app.scanners.checks.cve_detection import CVEDetectionAgent
from app.scanners.checks.http_method_analysis import HTTPMethodAnalysisAgent
from app.scanners.checks.information_disclosure import InformationDisclosureAgent
from app.scanners.checks.secret_analysis import SecretAnalysisAgent
from app.scanners.checks.security_headers import SecurityHeadersAgent
from app.scanners.checks.technology_fingerprinting import TechnologyFingerprintingAgent
from app.scanners.checks.tls_configuration import TLSConfigurationAgent
from app.scanners.checks.sensitive_file_discovery import SensitiveFileDiscoveryAgent
from app.scanners.checks.sql_injection import SQLInjectionDetectionAgent
from app.scanners.checks.xss_detection import XSSDetectionAgent
from app.scanners.executor import AgentExecutor, SecurityAgent
from app.scanners.recon.crtsh_provider import CrtShSubdomainProvider
from app.scanners.recon.directory_discovery import DirectoryDiscoveryAgent
from app.scanners.recon.dns_enumeration import DNSEnumerationAgent
from app.scanners.recon.dns_provider import DNSRecordProvider
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent
from app.scanners.recon.live_host_discovery import LiveHostDiscoveryAgent
from app.scanners.recon.port_scanning import PortScanningAgent
from app.scanners.recon.subdomain_discovery import SubdomainDiscoveryAgent
from app.scanners.recon.web_crawling import WebCrawlingAgent
from app.scanners.registry import AGENT_REGISTRY, AgentDefinition


def build_default_agent_implementations() -> dict[str, SecurityAgent]:
    """Return the default mapping of enabled agent IDs to implementations."""
    return {
        "A01": SubdomainDiscoveryAgent(CrtShSubdomainProvider()),
        "A02": DNSEnumerationAgent(DNSRecordProvider()),
        "A03": LiveHostDiscoveryAgent(),
        "A04": PortScanningAgent(),
        "A05": WebCrawlingAgent(),
        "A06": TechnologyFingerprintingAgent(),
        "A07": DirectoryDiscoveryAgent(),
        "A08": SensitiveFileDiscoveryAgent(),
        "A09": JavaScriptDiscoveryAgent(),
        "A10": SecretAnalysisAgent(),
        "A11": SecurityHeadersAgent(),
        "A12": TLSConfigurationAgent(),
        "A13": CVEDetectionAgent(),
        "A14": InformationDisclosureAgent(),
        "A15": CookieSecurityAgent(),
        "A16": HTTPMethodAnalysisAgent(),
        "A17": ActiveParameterAnalysisAgent(),
        "A18": SQLInjectionDetectionAgent(),
        "A19": XSSDetectionAgent(),
    }


@dataclass(frozen=True)
class OrchestrationResult:
    """Aggregated output from running enabled agents in dependency order."""

    results: dict[str, AgentResult]
    findings: tuple[ScanFinding, ...]
    discovered_assets: tuple[DiscoveredAsset, ...]


class AgentOrchestrator:
    """Execute registered agents in topological batches via AgentExecutor."""

    def __init__(
        self,
        implementations: Mapping[str, SecurityAgent] | None = None,
        registry: Mapping[str, AgentDefinition] | None = None,
        max_workers: int = 5,
    ) -> None:
        self.registry = registry if registry is not None else AGENT_REGISTRY
        all_impls = (
            dict(implementations)
            if implementations is not None
            else build_default_agent_implementations()
        )
        enabled_impls = {
            agent_id: impl
            for agent_id, impl in all_impls.items()
            if agent_id in self.registry and self.registry[agent_id].enabled
        }
        self.executor = AgentExecutor(
            implementations=enabled_impls,
            registry=self.registry,
            max_workers=max_workers,
        )

    def _execution_batches(self, agent_ids: tuple[str, ...]) -> list[tuple[str, ...]]:
        """Group requested agents into dependency-ordered concurrent batches."""
        remaining = set(agent_ids)
        completed: set[str] = set()
        batches: list[tuple[str, ...]] = []

        while remaining:
            ready = tuple(
                sorted(
                    agent_id
                    for agent_id in remaining
                    if all(
                        dep in completed or dep not in remaining
                        for dep in self.registry[agent_id].dependencies
                    )
                )
            )
            if not ready:
                raise ValueError("Cyclic or unsatisfiable agent dependencies.")
            batches.append(ready)
            completed.update(ready)
            remaining.difference_update(ready)

        return batches

    def run(
        self,
        context: AgentExecutionContext,
        agent_ids: tuple[str, ...] | None = None,
        on_batch_complete: Callable[[dict[str, AgentResult], datetime, datetime], None] | None = None,
        on_batch_start: Callable[[tuple[str, ...], tuple[DiscoveredAsset, ...]], None] | None = None,
    ) -> OrchestrationResult:
        """Run the specified (or all enabled) agents and aggregate outputs."""
        target_ids = (
            agent_ids
            if agent_ids is not None
            else tuple(sorted(self.executor.implementations.keys()))
        )

        batches = self._execution_batches(target_ids)
        all_results: dict[str, AgentResult] = {}
        all_findings: list[ScanFinding] = []
        assets: list[DiscoveredAsset] = list(context.discovered_assets)
        seen_assets = {(a.asset_type, a.value) for a in assets}

        for batch in batches:
            batch_context = replace(context, discovered_assets=tuple(assets))
            if on_batch_start is not None:
                on_batch_start(batch, batch_context.discovered_assets)
            batch_started = datetime.now(timezone.utc)
            batch_results = self.executor.execute_batch(batch, batch_context)
            batch_completed = datetime.now(timezone.utc)
            all_results.update(batch_results)

            for agent_id in batch:
                result = batch_results[agent_id]
                all_findings.extend(result.findings)
                for candidate in result.asset_candidates:
                    key = (candidate.asset_type, candidate.value)
                    if key in seen_assets:
                        continue
                    seen_assets.add(key)
                    assets.append(
                        DiscoveredAsset(
                            value=candidate.value,
                            asset_type=candidate.asset_type,
                            source_agent=agent_id,
                            discovered_at=batch_completed,
                            metadata=dict(candidate.metadata),
                            scope_status="in_scope",
                        )
                    )

            if on_batch_complete is not None:
                on_batch_complete(batch_results, batch_started, batch_completed)

        return OrchestrationResult(
            results=all_results,
            findings=tuple(all_findings),
            discovered_assets=tuple(assets),
        )
