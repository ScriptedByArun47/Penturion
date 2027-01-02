"""Unit tests for Batch 3 agents: A04, A07, A08, and A13."""

from datetime import datetime, timezone
from threading import Event
from unittest.mock import patch

import httpx
import pytest

from app.scanners.agent_context import (
    AgentExecutionContext,
    AssetCandidate,
    DiscoveredAsset,
)
from app.scanners.checks.cve_detection import CVEDetectionAgent
from app.scanners.checks.sensitive_file_discovery import SensitiveFileDiscoveryAgent
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.dns_safety import ResolvedDestination
from app.scanners.recon.directory_discovery import DirectoryDiscoveryAgent
from app.scanners.recon.port_scanning import PortScanningAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(discovered_assets=(), cancel_event=None):
    default_assets = (
        DiscoveredAsset(
            value="https://app.example.com/",
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )
    return AgentExecutionContext(
        scan_id="scan-batch3",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=cancel_event or Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=discovered_assets or default_assets,
    )


def client_factory_for(handler):
    transport = httpx.MockTransport(handler)
    return lambda timeout: httpx.Client(transport=transport, timeout=timeout)


def test_a04_port_scanning_detects_open_ports():
    class FakeProber:
        def is_open(self, ip_address: str, port: int, timeout: float) -> bool:
            assert ip_address == "93.184.216.34"
            return port in {80, 443}

    dest = ResolvedDestination(
        hostname="app.example.com",
        addresses=("93.184.216.34",),
    )

    with patch(
        "app.scanners.recon.port_scanning.resolve_public_destination",
        return_value=dest,
    ):
        result = PortScanningAgent(prober=FakeProber()).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A04"
    assert result.asset_candidates == (
        AssetCandidate(
            value="app.example.com:80",
            asset_type="open_port",
            metadata={
                "host": "app.example.com",
                "ip": "93.184.216.34",
                "port": 80,
                "state": "open",
                "protocol": "tcp",
                "service": "http",
                "version": None,
            },
        ),
        AssetCandidate(
            value="app.example.com:443",
            asset_type="open_port",
            metadata={
                "host": "app.example.com",
                "ip": "93.184.216.34",
                "port": 443,
                "state": "open",
                "protocol": "tcp",
                "service": "https",
                "version": None,
            },
        ),
    )


def test_a07_directory_discovery_finds_existing_paths():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path in {"/robots.txt", "/admin"}:
            return httpx.Response(200 if req.url.path == "/robots.txt" else 403)
        return httpx.Response(404)

    result = DirectoryDiscoveryAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A07"
    values = {c.value for c in result.asset_candidates}
    assert values == {
        "https://app.example.com/robots.txt",
        "https://app.example.com/admin",
    }


def test_a08_sensitive_file_discovery_flags_exposed_files():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.env":
            return httpx.Response(200, text="DB_PASSWORD=secret")
        return httpx.Response(404)

    result = SensitiveFileDiscoveryAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A08"
    assert len(result.findings) == 1
    assert result.findings[0].severity == "high"
    assert result.findings[0].evidence["url"] == "https://app.example.com/.env"


def test_a13_cve_detection_matches_fingerprinted_technologies():
    tech_assets = (
        DiscoveredAsset(
            value="Apache/2.4.49",
            asset_type="technology",
            source_agent="A06",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={"url": "https://app.example.com/"},
        ),
    )

    result = CVEDetectionAgent().execute(make_context(discovered_assets=tech_assets))

    assert result.success is True
    assert result.agent_id == "A13"
    assert len(result.findings) == 1
    assert "CVE-2021-41773" in result.findings[0].title
    assert result.findings[0].severity == "critical"


@pytest.mark.parametrize(
    "agent",
    [
        PortScanningAgent(),
        DirectoryDiscoveryAgent(),
        SensitiveFileDiscoveryAgent(),
        CVEDetectionAgent(),
    ],
)
def test_batch3_agents_respect_cancellation(agent):
    cancel = Event()
    cancel.set()
    with pytest.raises(AgentExecutionCancelled):
        agent.execute(make_context(cancel_event=cancel))
