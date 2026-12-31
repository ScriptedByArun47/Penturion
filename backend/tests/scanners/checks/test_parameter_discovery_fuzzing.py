"""Unit and integration tests for parameter discovery, normalization, and A18/A19 fuzzing."""

from __future__ import annotations

import html
import sqlite3
from datetime import datetime, timezone
from threading import Event
from urllib.parse import parse_qs

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.testclient import TestClient

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.sql_injection import SQLInjectionDetectionAgent
from app.scanners.checks.xss_detection import XSSDetectionAgent
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent
from app.scanners.recon.parameter_discovery import (
    collect_normalized_parameters,
    extract_html_inputs,
    extract_js_api_calls,
)
from app.scanners.recon.web_crawling import WebCrawlingAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(
    extra_assets: tuple[DiscoveredAsset, ...] = (),
    *,
    live_url: str = "https://app.example.com/",
) -> AgentExecutionContext:
    assets = (
        DiscoveredAsset(
            value=live_url,
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        *extra_assets,
    )
    return AgentExecutionContext(
        scan_id="scan-param-fuzz",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_html_input_extractor_handles_malformed_html_multiple_forms_and_controls():
    malformed_html = """
    <html><body>
      <a href="/search?q=books&sort=asc">Search</a>
      <a href="https://evil.other.com/phish?x=1">External</a>
      <form method="get" action="/filter">
        <input type="text" name="category" value="tech">
        <select name="region"><option value="us">US</option><option value="eu" selected>EU</option></select>
      <form method="POST" action="/profile/save" enctype="application/x-www-form-urlencoded">
        <input type="hidden" name="account_id" value="42">
        <textarea name="bio">hello</textarea>
        <button type="submit" name="action_btn" value="save">Save</button>
      </form>
      <form method="post">
        <input name="inline_token" value="abc">
      </form>
    </body>
    """
    links, forms = extract_html_inputs(malformed_html)

    assert "/search?q=books&sort=asc" in links
    assert len(forms) == 3

    assert forms[0].method == "GET"
    assert forms[0].action == "/filter"
    assert {f.name: f.default_value for f in forms[0].fields} == {
        "category": "tech",
        "region": "eu",
    }

    assert forms[1].method == "POST"
    assert forms[1].action == "/profile/save"
    locs = {f.name: f.location for f in forms[1].fields}
    assert locs["account_id"] == "hidden"
    assert locs["bio"] == "form_body"
    assert locs["action_btn"] == "form_body"

    assert forms[2].method == "POST"
    assert forms[2].action == ""
    assert forms[2].fields[0].name == "inline_token"


def test_parameter_normalization_deduplicates_and_preserves_distinct_locations():
    assets = (
        DiscoveredAsset(
            value="https://app.example.com/items?id=10",
            asset_type="url",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="https://app.example.com/items?id=99",
            asset_type="endpoint",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="https://app.example.com/items",
            asset_type="endpoint",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={
                "method": "POST",
                "form_params": ["id", "csrf_note"],
                "input_locations": {"id": "hidden", "csrf_note": "form_body"},
            },
        ),
        DiscoveredAsset(
            value="https://evil.other.com/leak?id=1",
            asset_type="url",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )

    params = collect_normalized_parameters(make_context(extra_assets=assets))
    keys = [(p.method, p.location, p.name) for p in params]

    # Duplicate GET query param 'id' collapsed to 1; POST hidden 'id' preserved separately
    assert keys.count(("GET", "query", "id")) == 1
    assert ("POST", "hidden", "id") in keys
    assert ("POST", "form_body", "csrf_note") in keys
    assert all("evil.other.com" not in p.target_url for p in params)


def test_js_api_call_extraction_discovers_json_parameters():
    js = """
    fetch('/api/orders', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ order_id: 123, coupon: 'SAVE10' })
    });
    """
    calls = extract_js_api_calls(js)
    assert calls == [("/api/orders", "POST", ["order_id", "coupon"])]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/static/app.js":
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text=js)
        return httpx.Response(200, headers={"content-type": "text/html"}, text='<script src="/static/app.js"></script>')

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    res = JavaScriptDiscoveryAgent(client_factory=factory).execute(make_context())
    assert res.success is True
    ep = next(c for c in res.asset_candidates if c.value == "https://app.example.com/api/orders")
    assert ep.metadata["method"] == "POST"
    assert ep.metadata["content_type"] == "application/json"
    assert ep.metadata["form_params"] == ["order_id", "coupon"]


def test_end_to_end_crawl_discovers_forms_and_feeds_sqli_and_xss_agents():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items (id, name) VALUES (1, 'Widget'), (2, 'Gadget')")
    conn.commit()

    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def index():
        return """
        <html><body>
          <a href="/search?q=Widget">Search</a>
          <form method="POST" action="/comment">
            <input type="hidden" name="item_id" value="1">
            <textarea name="body">nice</textarea>
            <button type="submit">Post</button>
          </form>
          <form method="GET" action="/safe">
            <input type="text" name="msg" value="ok">
          </form>
        </body></html>
        """

    @app.get("/search", response_class=HTMLResponse)
    def search(q: str = "Widget"):
        return f"<html><body><p>Results for {q}</p></body></html>"

    @app.post("/comment", response_class=HTMLResponse)
    async def comment(request: Request):
        raw = (await request.body()).decode("utf-8", errors="replace")
        form = parse_qs(raw)
        item_id = form.get("item_id", ["1"])[0]
        body = form.get("body", [""])[0]
        try:
            row = conn.execute(f"SELECT name FROM items WHERE id = {item_id}").fetchone()
            return f"<html><body>Item: {row[0] if row else 'none'} | Comment: {body}</body></html>"
        except sqlite3.OperationalError as exc:
            return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)

    @app.get("/safe", response_class=HTMLResponse)
    def safe(msg: str = "ok"):
        return f"<html><body><p>{html.escape(msg, quote=True)}</p></body></html>"

    factory = lambda timeout: TestClient(app, base_url="https://app.example.com")

    # 1. A05 Web Crawling extracts GET link, GET form, and POST form (with hidden field)
    a05_res = WebCrawlingAgent(client_factory=factory, enable_external_tool=False).execute(make_context())
    assert a05_res.success is True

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
    enriched_ctx = make_context(extra_assets=discovered)

    # 2. A18 SQL Injection detects SQLi in the hidden POST parameter 'item_id'
    a18_res = SQLInjectionDetectionAgent(client_factory=factory, enable_external_tool=False).execute(enriched_ctx)
    assert a18_res.success is True
    assert any(
        f.evidence.get("parameter") == "item_id" and f.evidence.get("detection_type") == "error_based"
        for f in a18_res.findings
    )

    # 3. A19 XSS Detection detects reflected XSS in GET 'q' & POST 'body', ignoring safe escaped '/safe'
    a19_res = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
        enable_external_tool=False,
    ).execute(enriched_ctx)
    assert a19_res.success is True
    xss_params = {f.evidence.get("parameter") for f in a19_res.findings}
    assert "q" in xss_params
    assert "body" in xss_params
    assert "msg" not in xss_params
