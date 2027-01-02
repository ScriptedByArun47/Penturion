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


def test_a05_respects_controlled_crawl_depth_and_skips_static_assets():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    '<a href="/level1">L1</a>'
                    '<a href="/static/logo.png">Logo</a>'
                    '<a href="/styles/site.css">CSS</a>'
                    '<a href="javascript:void(0)">JS</a>'
                    '<a href="mailto:sec@example.com">Mail</a>'
                ),
            )
        if req.url.path == "/level1":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<a href="/level2">L2</a>',
            )
        if req.url.path == "/level2":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<form action="/level3/submit" method="POST"><input name="note" type="text"/></form>',
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    root_asset = DiscoveredAsset(
        value="https://app.example.com/",
        asset_type="live_host",
        source_agent="A03",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )

    # Depth 1: should discover /level1, skip static/mailto/javascript, and NOT crawl into /level2
    ctx_d1 = AgentExecutionContext(
        scan_id="scan-depth-1",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(root_asset,),
        metadata={"crawl_depth": 1},
    )
    res_d1 = WebCrawlingAgent(client_factory=factory, enable_external_tool=False).execute(ctx_d1)
    assert res_d1.success is True
    vals_d1 = {c.value for c in res_d1.asset_candidates}
    assert "https://app.example.com/level1" in vals_d1
    assert "https://app.example.com/level2" not in vals_d1
    assert "https://app.example.com/static/logo.png" not in vals_d1
    assert "https://app.example.com/styles/site.css" not in vals_d1

    # Depth 3: should follow /level1 -> /level2 -> discover /level3/submit form endpoint
    ctx_d3 = AgentExecutionContext(
        scan_id="scan-depth-3",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(root_asset,),
        metadata={"crawl_depth": 3},
    )
    res_d3 = WebCrawlingAgent(client_factory=factory, enable_external_tool=False).execute(ctx_d3)
    assert res_d3.success is True
    assert res_d3.metadata["crawl_depth"] == 3
    vals_d3 = {c.value for c in res_d3.asset_candidates}
    assert "https://app.example.com/level2" in vals_d3
    assert "https://app.example.com/level3/submit" in vals_d3


def test_a05_crawl_feeds_a17_a18_a19_vulnerability_detection():
    from urllib.parse import parse_qs
    from app.scanners.checks.active_parameter_analysis import ActiveParameterAnalysisAgent
    from app.scanners.checks.sql_injection import SQLInjectionDetectionAgent
    from app.scanners.checks.xss_detection import XSSDetectionAgent

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<a href="/redir-portal">Go</a>',
            )
        if req.url.path == "/redir-portal":
            return httpx.Response(302, headers={"location": "/portal"})
        if req.url.path == "/portal":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    '<a href="/items?q=hello">Items</a>'
                    '<a href="/go?next=/home">Go</a>'
                    '<iframe src="/embed?id=42"></iframe>'
                    '<form action="/comment" method="POST"><input name="msg" type="text"/></form>'
                    "<script>fetch('/api/orders', {method: 'POST', body: JSON.stringify({order_id: 1})})</script>"
                ),
            )
        if req.url.path == "/go":
            nxt = req.url.params.get("next", "/home")
            return httpx.Response(302, headers={"location": nxt})
        if req.url.path == "/items":
            q = req.url.params.get("q", "")
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<div>Search: {q}</div>",
            )
        if req.url.path == "/embed":
            item_id = req.url.params.get("id", "42")
            if "'" in item_id or '"' in item_id:
                return httpx.Response(
                    500,
                    headers={"content-type": "text/html"},
                    text="You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
                )
            return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<div>Item {item_id}</div>")
        if req.url.path == "/comment" and req.method == "POST":
            body = req.content.decode("utf-8")
            msg = parse_qs(body).get("msg", [""])[0]
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<p>{msg}</p>",
            )
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    root_asset = DiscoveredAsset(
        value="https://app.example.com/",
        asset_type="live_host",
        source_agent="A03",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )
    a05_ctx = AgentExecutionContext(
        scan_id="scan-e2e-crawl",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(root_asset,),
        metadata={"crawl_depth": 3},
    )
    a05_res = WebCrawlingAgent(client_factory=factory, enable_external_tool=False).execute(a05_ctx)
    assert a05_res.success is True

    by_val = {c.value: c for c in a05_res.asset_candidates}
    assert "https://app.example.com/items?q=hello" in by_val
    assert by_val["https://app.example.com/items?q=hello"].asset_type == "endpoint"
    assert "https://app.example.com/embed?id=42" in by_val
    assert "https://app.example.com/comment" in by_val
    assert "https://app.example.com/api/orders" in by_val
    assert by_val["https://app.example.com/api/orders"].metadata["form_params"] == ["order_id"]

    discovered = tuple(
        DiscoveredAsset(
            value=c.value,
            asset_type=c.asset_type,
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata=dict(c.metadata),
        )
        for c in a05_res.asset_candidates
    )
    vuln_ctx = AgentExecutionContext(
        scan_id="scan-e2e-vuln",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=discovered,
    )

    a17_res = ActiveParameterAnalysisAgent(client_factory=factory, enable_external_tool=False).execute(vuln_ctx)
    a18_res = SQLInjectionDetectionAgent(client_factory=factory, enable_external_tool=False).execute(vuln_ctx)
    a19_res = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
        enable_external_tool=False,
    ).execute(vuln_ctx)

    assert a17_res.success is True and len(a17_res.findings) >= 1
    assert a18_res.success is True and any("sql" in f.title.lower() for f in a18_res.findings)
    assert a19_res.success is True and any("xss" in f.title.lower() or "cross-site" in f.title.lower() for f in a19_res.findings)


