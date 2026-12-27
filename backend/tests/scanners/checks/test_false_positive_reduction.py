"""Unit tests verifying false-positive reductions and rich evidence collection."""

from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cookie_security import CookieSecurityAgent
from app.scanners.checks.http_method_analysis import HTTPMethodAnalysisAgent
from app.scanners.checks.secret_analysis import SecretAnalysisAgent
from app.scanners.checks.security_headers import SecurityHeadersAgent
from app.scanners.checks.sensitive_file_discovery import SensitiveFileDiscoveryAgent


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
        scan_id="scan-fp-test",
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


def test_a08_rejects_soft404_html_and_accepts_real_env():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.env":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                text="DB_HOST=localhost\nDB_PASSWORD=supersecret\n",
            )
        # Catch-all HTML soft-404 for everything else (including canary & /.git/HEAD)
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<!doctype html><html><body>Not Found</body></html>",
        )

    result = SensitiveFileDiscoveryAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert ".env" in finding.title
    assert finding.evidence["matched_signature"] == "env_key_value_syntax"
    assert finding.evidence["confidence"] == "high"


def test_a10_filters_placeholders_and_detects_real_tokens():
    js_asset = DiscoveredAsset(
        value="https://app.example.com/app.js",
        asset_type="javascript_asset",
        source_agent="A09",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
        metadata={
            "content": (
                'const fake = { api_key: "your_api_key_placeholder_here" };\n'
                'const real = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890";\n'
            )
        },
    )
    result = SecretAnalysisAgent().execute(make_context(extra_assets=(js_asset,)))

    assert result.success is True
    assert len(result.findings) == 1
    assert "GitHub Personal Access Token" in result.findings[0].title
    assert result.findings[0].evidence["line_number"] == 2
    assert result.findings[0].evidence["confidence"] == "high"


def test_a11_skips_hsts_on_http_and_skips_redirects():
    http_res = SecurityHeadersAgent(
        client_factory=client_factory_for(lambda req: httpx.Response(200, text="ok"))
    ).execute(make_context(url="http://app.example.com/"))
    assert all(
        f.evidence["missing_header"] != "strict-transport-security"
        for f in http_res.findings
    )

    redirect_res = SecurityHeadersAgent(
        client_factory=client_factory_for(lambda req: httpx.Response(301))
    ).execute(make_context(url="https://app.example.com/"))
    assert redirect_res.findings == ()


def test_a15_skips_httponly_for_csrf_cookie():
    headers = [("set-cookie", "csrftoken=xyz123; Secure; SameSite=Lax")]
    result = CookieSecurityAgent(
        client_factory=client_factory_for(lambda req: httpx.Response(200, headers=headers))
    ).execute(make_context())

    assert result.success is True
    assert result.findings == ()


def test_a16_ignores_allow_header_on_405_stub():
    result = HTTPMethodAnalysisAgent(
        client_factory=client_factory_for(
            lambda req: httpx.Response(405, headers={"Allow": "GET, DELETE, TRACE"})
        )
    ).execute(make_context())

    assert result.success is True
    assert result.findings == ()


def test_a14_detects_dotnet_node_ruby_traces_and_internal_ip_email():
    from app.scanners.checks.information_disclosure import InformationDisclosureAgent

    body = (
        "TypeError: Cannot read properties of undefined\n"
        "    at Object.<anonymous> (/srv/app/index.js:42:11)\n"
        "app/controllers/users_controller.rb:18:in `show'\n"
        "System.NullReferenceException: Object reference not set\n"
        "   at App.Controllers.HomeController.Index()\n"
        "Backend host: 10.24.12.88, contact: devops@corp-internal.io, ignore: user@example.com"
    )
    result = InformationDisclosureAgent(
        client_factory=client_factory_for(lambda req: httpx.Response(500, text=body))
    ).execute(make_context())

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Potential Node.js stack trace disclosed in response" in titles
    assert "Potential Ruby / Rails stack trace disclosed in response" in titles
    assert "Potential .NET stack trace disclosed in response" in titles
    assert "Internal IPv4 address disclosed in HTTP response" in titles
    assert titles["Internal IPv4 address disclosed in HTTP response"].evidence["internal_ips"] == ["10.24.12.88"]
    assert "Email address(es) disclosed in HTTP response" in titles
    assert titles["Email address(es) disclosed in HTTP response"].evidence["emails"] == ["devops@corp-internal.io"]


def test_a15_flags_broad_domain_and_host_prefix_violation():
    headers = [
        ("set-cookie", "sessionid=abc123; Domain=.example.com; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ("set-cookie", "__Host-token=xyz; Domain=app.example.com; Path=/app; Secure; HttpOnly; SameSite=Strict"),
    ]
    result = CookieSecurityAgent(
        client_factory=client_factory_for(lambda req: httpx.Response(200, headers=headers))
    ).execute(make_context())

    assert result.success is True
    titles = {f.title for f in result.findings}
    assert "Session cookie 'sessionid' sets overly broad Domain attribute" in titles
    assert "Cookie '__Host-token' violates __Host- prefix requirements" in titles


def test_a16_confirms_xst_when_trace_echoes_canary():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "OPTIONS":
            return httpx.Response(200, headers={"Allow": "GET, OPTIONS, TRACE"})
        if req.method == "TRACE":
            canary = req.headers.get("X-Penturion-Trace", "")
            return httpx.Response(200, text=f"TRACE / HTTP/1.1\r\nX-Penturion-Trace: {canary}\r\n")
        return httpx.Response(200)

    result = HTTPMethodAnalysisAgent(
        client_factory=client_factory_for(handler)
    ).execute(make_context())

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Cross-Site Tracing (XST) confirmed via TRACE echo" in titles
    xst = titles["Cross-Site Tracing (XST) confirmed via TRACE echo"]
    assert xst.severity == "medium"
    assert xst.evidence["xst_confirmed"] is True
