"""Unit tests for Batch 2 agents: A05, A06, A09, A10, and A12."""

from datetime import datetime, timedelta, timezone
from threading import Event

import httpx
import pytest

from app.scanners.agent_context import (
    AgentExecutionContext,
    AssetCandidate,
    DiscoveredAsset,
)
from app.scanners.checks.secret_analysis import SecretAnalysisAgent
from app.scanners.checks.technology_fingerprinting import TechnologyFingerprintingAgent
from app.scanners.checks.tls_configuration import (
    TLSConfigurationAgent,
    TLSProbeInfo,
)
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent
from app.scanners.recon.web_crawling import WebCrawlingAgent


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
        scan_id="scan-batch2",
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


def test_a06_technology_fingerprinting_detects_headers_and_body():
    html = '<html><head><meta name="generator" content="WordPress 6.4"></head><body>/wp-content/</body></html>'
    headers = {"Server": "nginx/1.24.0", "CF-RAY": "12345"}
    factory = client_factory_for(lambda req: httpx.Response(200, headers=headers, text=html))

    result = TechnologyFingerprintingAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A06"
    values = {c.value for c in result.asset_candidates}
    assert "nginx/1.24.0" in values
    assert "Cloudflare" in values
    assert "WordPress 6.4" in values
    assert "WordPress" in values


def test_a05_web_crawling_discovers_in_scope_urls_and_forms():
    html = (
        '<a href="/login">Login</a>'
        '<a href="https://evil.com/phish">External</a>'
        '<form action="/api/submit"></form>'
    )
    factory = client_factory_for(lambda req: httpx.Response(200, text=html))

    result = WebCrawlingAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A05"
    assert result.asset_candidates == (
        AssetCandidate(
            value="https://app.example.com/login",
            asset_type="url",
            metadata={"discovered_from": "https://app.example.com/"},
        ),
        AssetCandidate(
            value="https://app.example.com/api/submit",
            asset_type="endpoint",
            metadata={"discovered_from": "https://app.example.com/"},
        ),
    )


def test_a09_javascript_discovery_filters_external_scripts():
    html = (
        '<script src="/static/app.js"></script>'
        '<script src="https://cdn.other.com/lib.js"></script>'
    )
    factory = client_factory_for(lambda req: httpx.Response(200, text=html))

    result = JavaScriptDiscoveryAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A09"
    assert result.asset_candidates == (
        AssetCandidate(
            value="https://app.example.com/static/app.js",
            asset_type="javascript_asset",
            metadata={"discovered_from": "https://app.example.com/"},
        ),
    )


def test_a10_secret_analysis_detects_and_masks_secrets():
    js_assets = (
        DiscoveredAsset(
            value="https://app.example.com/static/app.js",
            asset_type="javascript_asset",
            source_agent="A09",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={"content": 'const key = "AKIA1234567890ABCDEF";'},
        ),
    )

    result = SecretAnalysisAgent().execute(make_context(discovered_assets=js_assets))

    assert result.success is True
    assert result.agent_id == "A10"
    assert len(result.findings) == 1
    assert result.findings[0].severity == "high"
    assert "AKIA1234567890ABCDEF" not in str(result.findings[0].evidence)


def test_a12_tls_configuration_flags_deprecated_protocol_and_expired_cert():
    class FakeInspector:
        def inspect(self, hostname: str, port: int, timeout: float) -> TLSProbeInfo:
            return TLSProbeInfo(
                protocol_version="TLSv1.1",
                cipher_name="AES128-SHA",
                not_after=datetime.now(timezone.utc) - timedelta(days=2),
            )

    result = TLSConfigurationAgent(inspector=FakeInspector()).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A12"
    titles = {f.title for f in result.findings}
    assert "Deprecated TLS protocol version negotiated" in titles
    assert "TLS certificate has expired" in titles


@pytest.mark.parametrize(
    "agent",
    [
        TechnologyFingerprintingAgent(),
        WebCrawlingAgent(),
        JavaScriptDiscoveryAgent(),
        SecretAnalysisAgent(),
        TLSConfigurationAgent(),
    ],
)
def test_batch2_agents_respect_cancellation(agent):
    cancel = Event()
    cancel.set()
    with pytest.raises(AgentExecutionCancelled):
        agent.execute(make_context(cancel_event=cancel))
