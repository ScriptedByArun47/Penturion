"""Unit tests for A11, A14, A15, and A16 HTTP security check agents."""

from datetime import datetime, timezone
from threading import Event

import httpx
import pytest

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cookie_security import CookieSecurityAgent
from app.scanners.checks.http_method_analysis import HTTPMethodAnalysisAgent
from app.scanners.checks.information_disclosure import InformationDisclosureAgent
from app.scanners.checks.security_headers import SecurityHeadersAgent
from app.scanners.executor import AgentExecutionCancelled


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(cancel_event=None):
    assets = (
        DiscoveredAsset(
            value="https://app.example.com/",
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )
    return AgentExecutionContext(
        scan_id="scan-checks",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=cancel_event or Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def client_factory_for(handler):
    transport = httpx.MockTransport(handler)
    return lambda timeout: httpx.Client(transport=transport, timeout=timeout)


def test_a11_security_headers_flags_missing_headers():
    factory = client_factory_for(lambda req: httpx.Response(200, text="ok"))
    result = SecurityHeadersAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A11"
    missing = {f.evidence["missing_header"] for f in result.findings}
    assert {
        "content-security-policy",
        "x-content-type-options",
        "strict-transport-security",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    }.issubset(missing)


def test_a11_security_headers_passes_when_all_present():
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=()",
    }
    factory = client_factory_for(lambda req: httpx.Response(200, headers=headers))
    result = SecurityHeadersAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.findings == ()


def test_a14_information_disclosure_detects_headers_and_traceback():
    headers = {
        "Server": "nginx/1.18.0",
        "X-Powered-By": "PHP/8.1.2",
    }
    body = "Traceback (most recent call last):\n  File 'app.py'"
    factory = client_factory_for(lambda req: httpx.Response(500, headers=headers, text=body))
    result = InformationDisclosureAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A14"
    titles = {f.title for f in result.findings}
    assert "Verbose Server header discloses software version" in titles
    assert "Technology disclosure via x-powered-by header" in titles
    assert "Potential Python traceback disclosed in response" in titles


def test_a15_cookie_security_detects_missing_flags():
    headers = [("set-cookie", "sessionid=abc123; Path=/")]
    factory = client_factory_for(lambda req: httpx.Response(200, headers=headers))
    result = CookieSecurityAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A15"
    titles = {f.title for f in result.findings}
    assert "Cookie 'sessionid' missing Secure attribute" in titles
    assert "Cookie 'sessionid' missing HttpOnly attribute" in titles
    assert "Cookie 'sessionid' missing SameSite attribute" in titles


def test_a15_cookie_security_passes_for_hardened_cookie():
    headers = [("set-cookie", "sessionid=abc123; Secure; HttpOnly; SameSite=Strict")]
    factory = client_factory_for(lambda req: httpx.Response(200, headers=headers))
    result = CookieSecurityAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.findings == ()


def test_a16_http_method_analysis_flags_unsafe_methods():
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method in {"OPTIONS", "TRACE"}
        if req.method == "TRACE":
            return httpx.Response(405)
        return httpx.Response(200, headers={"Allow": "GET, HEAD, OPTIONS, TRACE, DELETE"})

    factory = client_factory_for(handler)
    result = HTTPMethodAnalysisAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.agent_id == "A16"
    assert len(result.findings) == 1
    assert result.findings[0].evidence["flagged_methods"] == ["DELETE", "TRACE"]


@pytest.mark.parametrize(
    "agent_cls",
    [
        SecurityHeadersAgent,
        InformationDisclosureAgent,
        CookieSecurityAgent,
        HTTPMethodAnalysisAgent,
    ],
)
def test_check_agents_respect_cancellation(agent_cls):
    cancel = Event()
    cancel.set()
    with pytest.raises(AgentExecutionCancelled):
        agent_cls().execute(make_context(cancel_event=cancel))
