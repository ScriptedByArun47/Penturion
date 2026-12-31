"""Unit tests for A03 Live Host Discovery agent."""

from datetime import datetime, timezone
from threading import Event

import httpx
import pytest

from app.scanners.agent_context import (
    AgentExecutionContext,
    AssetCandidate,
    DiscoveredAsset,
)
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.live_host_discovery import LiveHostDiscoveryAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(discovered_assets=(), cancel_event=None):
    return AgentExecutionContext(
        scan_id="scan-a03",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=cancel_event or Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=discovered_assets,
    )


def test_discovers_live_hosts_with_https_and_http_fallback():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.example.com" and request.url.scheme == "https":
            return httpx.Response(200, text="ok")
        if request.url.host == "legacy.example.com" and request.url.scheme == "https":
            raise httpx.ConnectError("TLS unavailable")
        if request.url.host == "legacy.example.com" and request.url.scheme == "http":
            return httpx.Response(301, text="redirect")
        raise httpx.ConnectError("unreachable")

    transport = httpx.MockTransport(handler)
    agent = LiveHostDiscoveryAgent(
        client_factory=lambda timeout: httpx.Client(transport=transport, timeout=timeout)
    )

    assets = (
        DiscoveredAsset(
            value="api.example.com",
            asset_type="subdomain",
            source_agent="A01",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="legacy.example.com",
            asset_type="subdomain",
            source_agent="A01",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )

    result = agent.execute(make_context(discovered_assets=assets))

    assert result.success is True
    assert result.agent_id == "A03"
    assert result.asset_candidates == (
        AssetCandidate(
            value="https://api.example.com/",
            asset_type="live_host",
            metadata={"host": "api.example.com", "scheme": "https", "status_code": 200},
        ),
        AssetCandidate(
            value="http://legacy.example.com/",
            asset_type="live_host",
            metadata={"host": "legacy.example.com", "scheme": "http", "status_code": 301},
        ),
    )


def test_skips_out_of_scope_assets():
    called_hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_hosts.append(request.url.host)
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    agent = LiveHostDiscoveryAgent(
        client_factory=lambda timeout: httpx.Client(transport=transport, timeout=timeout)
    )

    assets = (
        DiscoveredAsset(
            value="evil.other.com",
            asset_type="subdomain",
            source_agent="A01",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )

    result = agent.execute(make_context(discovered_assets=assets))

    assert result.success is True
    assert "evil.other.com" not in called_hosts


def test_respects_cancellation():
    cancel = Event()
    cancel.set()
    agent = LiveHostDiscoveryAgent()

    with pytest.raises(AgentExecutionCancelled):
        agent.execute(make_context(cancel_event=cancel))


def test_a03_parses_httpx_jsonl_and_emits_technologies():
    import json

    in_scope = json.dumps(
        {
            "url": "https://app.example.com",
            "status_code": 200,
            "title": "App Portal",
            "content_length": 2048,
            "webserver": "nginx/1.18.0",
            "tech": ["Nginx", "React"],
        }
    )
    out_of_scope = json.dumps(
        {
            "url": "https://evil.other.com",
            "status_code": 200,
        }
    )

    agent = LiveHostDiscoveryAgent(
        enable_external_tool=True,
        httpx_runner=lambda hosts, timeout, rl, http_to: [in_scope, out_of_scope],
    )
    result = agent.execute(make_context())

    assert result.success is True
    live_hosts = [c for c in result.asset_candidates if c.asset_type == "live_host"]
    techs = [c for c in result.asset_candidates if c.asset_type == "technology"]
    assert len(live_hosts) == 1
    assert live_hosts[0].value == "https://app.example.com/"
    assert live_hosts[0].metadata["title"] == "App Portal"
    assert live_hosts[0].metadata["source"] == "httpx"
    assert {t.value for t in techs} == {"Nginx", "React"}


def test_a03_preserves_explicit_port_on_url_target():
    probed_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        probed_urls.append(str(request.url))
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    agent = LiveHostDiscoveryAgent(
        client_factory=lambda timeout: httpx.Client(transport=transport, timeout=timeout)
    )
    ctx = AgentExecutionContext(
        scan_id="scan-a03-port",
        target="https://app.example.com:4280/",
        target_type="url",
        authorized_value="https://app.example.com:4280/",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )
    result = agent.execute(ctx)
    assert result.success is True
    assert probed_urls == ["https://app.example.com:4280/"]
    assert result.asset_candidates[0].value == "https://app.example.com:4280/"

