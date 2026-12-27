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
