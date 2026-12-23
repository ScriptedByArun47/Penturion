"""Unit tests for A09 JavaScript discovery, content fetching, and A10 integration."""

from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.secret_analysis import SecretAnalysisAgent
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(extra_assets=()):
    assets = (
        DiscoveredAsset(
            value="https://app.example.com/",
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        *extra_assets,
    )
    return AgentExecutionContext(
        scan_id="scan-js-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a09_fetches_js_content_and_feeds_a10():
    js_body = (
        'fetch("/api/v1/users");\n'
        'const token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890";\n'
    )

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/static/app.js":
            return httpx.Response(200, text=js_body)
        return httpx.Response(
            200,
            text='<html><script src="/static/app.js"></script></html>',
        )

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    a09_res = JavaScriptDiscoveryAgent(client_factory=factory).execute(make_context())
    assert a09_res.success is True

    js_assets = [c for c in a09_res.asset_candidates if c.asset_type == "javascript_asset"]
    endpoints = [c for c in a09_res.asset_candidates if c.asset_type == "endpoint"]
    assert len(js_assets) == 1
    assert js_assets[0].metadata.get("content") == js_body
    assert any(e.value == "https://app.example.com/api/v1/users" for e in endpoints)

    # Feed A09 candidates directly into A10 SecretAnalysisAgent
    discovered = tuple(
        DiscoveredAsset(
            value=c.value,
            asset_type=c.asset_type,
            source_agent="A09",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata=dict(c.metadata),
        )
        for c in a09_res.asset_candidates
    )
    a10_res = SecretAnalysisAgent().execute(make_context(extra_assets=discovered))
    assert a10_res.success is True
    assert len(a10_res.findings) == 1
    assert "GitHub Personal Access Token" in a10_res.findings[0].title
