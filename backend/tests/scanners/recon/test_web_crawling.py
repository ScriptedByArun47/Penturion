"""Unit tests for A05 Web Crawling (Katana JSONL + depth-2 Python crawler)."""

import json
from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.recon.web_crawling import WebCrawlingAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context():
    asset = DiscoveredAsset(
        value="https://app.example.com/",
        asset_type="live_host",
        source_agent="A03",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )
    return AgentExecutionContext(
        scan_id="scan-crawl-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(asset,),
    )


def test_a05_parses_katana_jsonl_and_filters_scope():
    lines = [
        json.dumps(
            {
                "request": {
                    "endpoint": "https://app.example.com/api/v1/items?page=1",
                    "source": "https://app.example.com/",
                    "tag": "a",
                }
            }
        ),
        json.dumps(
            {
                "request": {
                    "endpoint": "https://evil.other.com/phish",
                    "source": "https://app.example.com/",
                }
            }
        ),
    ]
    agent = WebCrawlingAgent(
        enable_external_tool=True,
        katana_runner=lambda urls, depth, timeout: lines,
    )
    result = agent.execute(make_context())

    assert result.success is True
    assert len(result.asset_candidates) == 1
    assert result.asset_candidates[0].value == "https://app.example.com/api/v1/items?page=1"
    assert result.asset_candidates[0].asset_type == "endpoint"


def test_a05_python_depth2_crawls_discovered_links():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/portal":
            return httpx.Response(200, text='<form action="/api/checkout"></form>')
        return httpx.Response(200, text='<a href="/portal">Portal</a>')

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = WebCrawlingAgent(
        client_factory=factory,
        max_depth=2,
        enable_external_tool=False,
    ).execute(make_context())

    assert result.success is True
    values = {c.value: c.asset_type for c in result.asset_candidates}
    assert values == {
        "https://app.example.com/portal": "url",
        "https://app.example.com/api/checkout": "endpoint",
    }


def test_a05_authenticated_crawl_sends_auth_headers_and_extracts_post_forms():
    seen_auth: list[str | None] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_auth.append(req.headers.get("Authorization"))
        if req.headers.get("Authorization") != "Bearer secret-jwt":
            return httpx.Response(401, text="Unauthorized")
        if req.url.path == "/dashboard":
            return httpx.Response(
                200,
                text=(
                    '<form action="/api/profile" method="POST">'
                    '<input name="email" type="email" />'
                    '<input name="role" type="text" />'
                    "</form>"
                ),
            )
        return httpx.Response(200, text='<a href="/dashboard">Dashboard</a>')

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    asset = DiscoveredAsset(
        value="https://app.example.com/",
        asset_type="live_host",
        source_agent="A03",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )
    ctx = AgentExecutionContext(
        scan_id="scan-auth-crawl",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(asset,),
        metadata={"auth_headers": {"Authorization": "Bearer secret-jwt"}},
    )

    result = WebCrawlingAgent(
        client_factory=factory,
        max_depth=2,
        enable_external_tool=False,
    ).execute(ctx)

    assert result.success is True
    assert all(h == "Bearer secret-jwt" for h in seen_auth)
    endpoints = [c for c in result.asset_candidates if c.asset_type == "endpoint"]
    assert len(endpoints) == 1
    assert endpoints[0].value == "https://app.example.com/api/profile"
    assert endpoints[0].metadata["method"] == "POST"
    assert endpoints[0].metadata["form_params"] == ["email", "role"]
