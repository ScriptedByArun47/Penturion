"""Unit tests for Weak CSP/HSTS, CORS reflection, inline scripts, and .js.map source maps."""

import json
from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cookie_security import CookieSecurityAgent
from app.scanners.checks.secret_analysis import SecretAnalysisAgent
from app.scanners.checks.security_headers import SecurityHeadersAgent
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(url: str = "https://app.example.com/", extra_assets=()):
    assets = (
        DiscoveredAsset(
            value=url,
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        *extra_assets,
    )
    return AgentExecutionContext(
        scan_id="scan-owasp-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def client_factory_for(handler):
    transport = httpx.MockTransport(handler)
    return lambda timeout: httpx.Client(transport=transport, timeout=timeout)


def test_a11_detects_weak_csp_weak_hsts_and_cors_reflection():
    def handler(req: httpx.Request) -> httpx.Response:
        origin = req.headers.get("Origin")
        headers = {
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' *",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=60",
        }
        if origin:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        return httpx.Response(200, headers=headers, text="ok")

    result = SecurityHeadersAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Weak Content-Security-Policy configuration" in titles
    assert "Weak Strict-Transport-Security max-age" in titles
    assert "CORS arbitrary origin reflection with credentials" in titles
    assert titles["CORS arbitrary origin reflection with credentials"].severity == "high"


def test_a11_detects_cors_null_origin():
    def handler(req: httpx.Request) -> httpx.Response:
        origin = req.headers.get("Origin")
        headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        if origin == "null":
            headers["Access-Control-Allow-Origin"] = "null"
            headers["Access-Control-Allow-Credentials"] = "true"
        return httpx.Response(200, headers=headers, text="ok")

    result = SecurityHeadersAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].title == "CORS null origin allowed with credentials"
    assert result.findings[0].severity == "high"


def test_a09_extracts_inline_scripts_and_source_maps_into_a10():
    inline_secret = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    stripe_secret = "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz1234"
    map_payload = json.dumps(
        {
            "version": 3,
            "sources": ["src/config.ts"],
            "sourcesContent": [f'const stripe = "{stripe_secret}";'],
        }
    )

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/static/app.js":
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text="console.log(1);\n//# sourceMappingURL=app.js.map",
            )
        if req.url.path == "/static/app.js.map":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text=map_payload,
            )
        html = (
            '<html><script src="/static/app.js"></script>'
            f'<script>const tok = "{inline_secret}";</script></html>'
        )
        return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

    a09_res = JavaScriptDiscoveryAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert a09_res.success is True
    map_findings = [f for f in a09_res.findings if f.title == "JavaScript source map exposed"]
    assert len(map_findings) == 1
    assert map_findings[0].evidence["source_paths"] == ["src/config.ts"]
    map_assets = [c for c in a09_res.asset_candidates if c.asset_type == "source_map"]
    assert map_assets[0].metadata["source_paths"] == ["src/config.ts"]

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
    titles = {f.title for f in a10_res.findings}
    assert "GitHub Personal Access Token exposed in JavaScript asset" in titles
    assert "Stripe Live Secret Key exposed in JavaScript asset" in titles


def test_a11_detects_x_forwarded_host_reflection():
    def handler(req: httpx.Request) -> httpx.Response:
        xfh = req.headers.get("X-Forwarded-Host")
        if xfh:
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f'<link rel="canonical" href="https://{xfh}/">',
            )
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>ok</p>")

    result = SecurityHeadersAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    host_findings = [
        f for f in result.findings if f.title == "Host header / X-Forwarded-Host reflection detected"
    ]
    assert len(host_findings) == 1
    assert host_findings[0].severity == "medium"
    assert host_findings[0].evidence["reflected_in"] == "body"


def test_a15_correlates_weak_samesite_session_with_post_form_missing_csrf():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[("Set-Cookie", "sessionid=abcd1234; Path=/; HttpOnly; Secure")],
            text="ok",
        )

    post_form = DiscoveredAsset(
        value="https://app.example.com/account/email",
        asset_type="endpoint",
        source_agent="A05",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
        metadata={"method": "POST", "form_params": ["email"]},
    )

    result = CookieSecurityAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context(extra_assets=(post_form,)))

    assert result.success is True
    csrf_findings = [
        f for f in result.findings if f.title == "State-changing POST form lacks CSRF protection"
    ]
    assert len(csrf_findings) == 1
    assert csrf_findings[0].severity == "medium"
    assert csrf_findings[0].evidence["weak_session_cookies"] == ["sessionid"]


