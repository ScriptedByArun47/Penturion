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


def test_a05_merges_katana_and_a07_directories_with_html_form_extraction():
    from app.scanners.registry import AGENT_REGISTRY

    assert "A07" in AGENT_REGISTRY["A05"].dependencies
    assert "A08" in AGENT_REGISTRY["A17"].dependencies

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/admin":
            return httpx.Response(
                200,
                text='<form action="/admin/users" method="POST"><input type="hidden" name="org_id" value="7"><input name="q"></form>',
            )
        if req.url.path == "/search":
            return httpx.Response(
                200,
                text='<form action="/search/run" method="GET"><input name="term" value="abc"></form>',
            )
        return httpx.Response(200, text="<html><body>Home</body></html>")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    katana_lines = [
        json.dumps(
            {
                "request": {
                    "endpoint": "https://app.example.com/search",
                    "source": "https://app.example.com/",
                    "tag": "a",
                }
            }
        )
    ]

    assets = (
        DiscoveredAsset(
            value="https://app.example.com/",
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="https://app.example.com/admin",
            asset_type="directory",
            source_agent="A07",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )
    ctx = AgentExecutionContext(
        scan_id="scan-merge-crawl",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )

    result = WebCrawlingAgent(
        client_factory=factory,
        enable_external_tool=True,
        katana_runner=lambda urls, depth, timeout: katana_lines,
    ).execute(ctx)

    assert result.success is True
    by_val = {c.value: c for c in result.asset_candidates}
    assert "https://app.example.com/admin/users" in by_val
    assert by_val["https://app.example.com/admin/users"].metadata["form_params"] == ["org_id", "q"]
    assert by_val["https://app.example.com/admin/users"].metadata["input_locations"]["org_id"] == "hidden"
    assert "https://app.example.com/search/run?term=abc" in by_val

