"""Unit tests for A17 Active Parameter Analysis (Open Redirect, Reflection, DB error)."""

from datetime import datetime, timezone
from threading import Event
from urllib.parse import parse_qs

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.active_parameter_analysis import ActiveParameterAnalysisAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(urls: tuple[str, ...]):
    assets = tuple(
        DiscoveredAsset(
            value=u,
            asset_type="endpoint",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        )
        for u in urls
    )
    return AgentExecutionContext(
        scan_id="scan-a17-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a17_detects_open_redirect_reflection_and_db_error():
    def handler(req: httpx.Request) -> httpx.Response:
        qs = parse_qs(req.url.query.decode("utf-8"))
        if req.url.path == "/login" and "next" in qs:
            val = qs["next"][0]
            if "penturion-redirect.invalid" in val:
                return httpx.Response(302, headers={"Location": val})
            return httpx.Response(200, text="login page")

        if req.url.path == "/search" and "q" in qs:
            val = qs["q"][0]
            if "penturion9x7" in val:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text=f"<p>Results for {val}</p>",
                )
            if val == "'":
                return httpx.Response(
                    500,
                    headers={"content-type": "text/html"},
                    text="You have an error in your SQL syntax near ''",
                )
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<p>Results for test</p>",
            )

        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = ActiveParameterAnalysisAgent(
        client_factory=factory,
        enable_external_tool=False,
    ).execute(
        make_context(
            (
                "https://app.example.com/login?next=/home",
                "https://app.example.com/search?q=test",
                "https://app.example.com/logout?next=/",
            )
        )
    )

    assert result.success is True
    assert result.agent_id == "A17"
    titles = {f.title: f for f in result.findings}
    assert "Open redirect via 'next' parameter" in titles
    assert "Unencoded input reflection in 'q' (XSS risk)" in titles
    assert "Database error triggered via 'q' (SQLi risk)" in titles
    assert titles["Database error triggered via 'q' (SQLi risk)"].severity == "high"
    # /logout should have been skipped
    assert len(result.findings) == 3


def test_a17_authenticated_post_forms_and_two_user_idor():
    def handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization")
        if req.url.path == "/api/orders" and req.method == "GET":
            if not auth:
                return httpx.Response(401, text="Unauthorized")
            return httpx.Response(200, json={"order_id": 42, "total": 99.0})

        if req.url.path == "/profile/update" and req.method == "POST":
            if auth != "Bearer userA":
                return httpx.Response(403, text="Forbidden")
            form = parse_qs(req.content.decode("utf-8"))
            bio = form.get("bio", [""])[0]
            if "penturion9x7" in bio:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text=f"<div>Updated: {bio}</div>",
                )
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<div>Updated</div>")

        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    assets = (
        DiscoveredAsset(
            value="https://app.example.com/api/orders?order_id=42",
            asset_type="endpoint",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="https://app.example.com/profile/update",
            asset_type="endpoint",
            source_agent="A05",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={"method": "POST", "form_params": ["bio"]},
        ),
    )
    ctx = AgentExecutionContext(
        scan_id="scan-a17-auth",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
        metadata={
            "auth_headers": {"Authorization": "Bearer userA"},
            "secondary_auth_headers": {"Authorization": "Bearer userB"},
        },
    )

    result = ActiveParameterAnalysisAgent(
        client_factory=factory,
        enable_external_tool=False,
    ).execute(ctx)

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Potential IDOR / Broken Access Control across user sessions" in titles
    assert titles["Potential IDOR / Broken Access Control across user sessions"].severity == "high"
    assert "Unencoded POST input reflection in 'bio' (XSS risk)" in titles


def test_a17_detects_boolean_sqli_ssti_and_path_traversal():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/items":
            id_val = req.url.params.get("id", "")
            if id_val == "12" or id_val == "12 AND 1=1":
                return httpx.Response(200, text="Item #12: Widget Pro - In Stock " * 3)
            if id_val == "12 AND 1=2":
                return httpx.Response(200, text="No item found.")
            return httpx.Response(200, text="Item #12: Widget Pro - In Stock " * 3)

        if req.url.path == "/greet":
            name = req.url.params.get("name", "")
            if name == "{{73*191}}":
                return httpx.Response(200, text="Hello 13943")
            return httpx.Response(200, text="Hello guest")

        if req.url.path == "/download":
            f = req.url.params.get("file", "")
            if "../../../../etc/passwd" in f:
                return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\n")
            return httpx.Response(200, text="report.pdf bytes")

        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = ActiveParameterAnalysisAgent(
        client_factory=factory,
        enable_external_tool=False,
    ).execute(
        make_context(
            (
                "https://app.example.com/items?id=12",
                "https://app.example.com/greet?name=guest",
                "https://app.example.com/download?file=report.pdf",
            )
        )
    )

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Potential boolean-based blind SQLi in 'id'" in titles
    assert titles["Potential boolean-based blind SQLi in 'id'"].severity == "high"
    assert "Potential Server-Side Template Injection (SSTI) in 'name'" in titles
    assert titles["Potential Server-Side Template Injection (SSTI) in 'name'"].severity == "critical"
    assert "Path traversal / arbitrary file read via 'file'" in titles
    assert titles["Path traversal / arbitrary file read via 'file'"].severity == "high"


def test_a17_ssti_ignores_literal_unevaluated_reflection():
    def handler(req: httpx.Request) -> httpx.Response:
        val = req.url.params.get("q", "")
        return httpx.Response(200, text=f"Search: {val}")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = ActiveParameterAnalysisAgent(
        client_factory=factory,
        enable_external_tool=False,
    ).execute(make_context(("https://app.example.com/search?q=hello",)))

    assert result.success is True
    assert not any("ssti" in f.title.lower() for f in result.findings)


def test_a17_detects_ssrf_candidate_via_outbound_fetch_error():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/fetch":
            target = req.url.params.get("url", "")
            if "penturion-ssrf.invalid" in target:
                return httpx.Response(
                    502,
                    text="Upstream error: getaddrinfo ENOTFOUND penturion-ssrf.invalid",
                )
            return httpx.Response(200, text="fetched ok")
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = ActiveParameterAnalysisAgent(
        client_factory=factory,
        enable_external_tool=False,
    ).execute(make_context(("https://app.example.com/fetch?url=https://example.com/feed",)))

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Potential SSRF via 'url' parameter" in titles
    assert titles["Potential SSRF via 'url' parameter"].severity == "high"


def test_a17_probes_json_api_body_and_path_segment_idor():
    def handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization")
        if req.url.path == "/api/orders/42" and req.method == "GET":
            if not auth:
                return httpx.Response(401, text="Unauthorized")
            return httpx.Response(200, json={"order_id": 42, "owner": "userA"})

        if req.url.path == "/api/users" and req.method == "POST":
            ctype = req.headers.get("content-type", "")
            assert "application/json" in ctype
            payload = req.content.decode("utf-8")
            if "'" in payload:
                return httpx.Response(500, text="SQLSTATE[42000]: syntax error")
            return httpx.Response(200, json={"ok": True})

        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    assets = (
        DiscoveredAsset(
            value="https://app.example.com/api/orders/42",
            asset_type="endpoint",
            source_agent="A08",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="https://app.example.com/api/users",
            asset_type="endpoint",
            source_agent="A08",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={
                "method": "POST",
                "openapi_path": "/api/users",
                "form_params": ["username"],
            },
        ),
    )
    ctx = AgentExecutionContext(
        scan_id="scan-a17-json-path",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
        metadata={
            "auth_headers": {"Authorization": "Bearer userA"},
            "secondary_auth_headers": {"Authorization": "Bearer userB"},
        },
    )

    result = ActiveParameterAnalysisAgent(
        client_factory=factory,
        enable_external_tool=False,
    ).execute(ctx)

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Potential IDOR / Broken Access Control on path resource" in titles
    assert "Database error triggered via POST 'username' (SQLi risk)" in titles



