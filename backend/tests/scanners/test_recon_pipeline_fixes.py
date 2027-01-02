"""Regression tests for recon agent bug fixes against a local test site."""

from __future__ import annotations

from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cookie_security import CookieSecurityAgent
from app.scanners.checks.cve_detection import CVEDetectionAgent
from app.scanners.checks.http_method_analysis import HTTPMethodAnalysisAgent
from app.scanners.checks.technology_fingerprinting import TechnologyFingerprintingAgent
from app.scanners.checks.tls_configuration import TLSConfigurationAgent, TLSProbeInfo
from app.scanners.recon.directory_discovery import DirectoryDiscoveryAgent
from app.scanners.recon.dns_enumeration import DNSEnumerationAgent
from app.scanners.recon.dns_provider import DNSRecordData
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent
from app.scanners.recon.port_scanning import PortScanningAgent
from app.scanners.recon.web_crawling import WebCrawlingAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def test_a02_enumerates_subdomains_without_asset_id_and_url_targets():
    class FakeDNSProvider:
        def collect(self, *, hostname, timeout_seconds, cancel_event):
            return [DNSRecordData(record_name=hostname, record_type="A", value="93.184.216.34", ttl=300)]

    ctx = AgentExecutionContext(
        scan_id="scan-a02-fix",
        target="https://pentest-ground.com:4280/",
        target_type="url",
        authorized_value="https://pentest-ground.com:4280/",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(
            DiscoveredAsset(
                value="sub.pentest-ground.com",
                asset_type="subdomain",
                source_agent="A01",
                discovered_at=datetime.now(timezone.utc),
                scope_status="in_scope",
                asset_id=None,
            ),
        ),
    )
    res = DNSEnumerationAgent(provider=FakeDNSProvider(), enable_external_tool=False).execute(ctx)
    assert res.success is True
    names = {r.record_name for r in res.dns_records}
    assert "sub.pentest-ground.com" in names
    assert res.metadata["dns_records_count"] >= 1

    # With no subdomains discovered on a URL target, it falls back to the target hostname
    ctx_empty = AgentExecutionContext(
        scan_id="scan-a02-fix-empty",
        target="https://pentest-ground.com:4280/",
        target_type="url",
        authorized_value="https://pentest-ground.com:4280/",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )
    res_empty = DNSEnumerationAgent(provider=FakeDNSProvider(), enable_external_tool=False).execute(ctx_empty)
    assert res_empty.success is True
    assert {r.record_name for r in res_empty.dns_records} == {"pentest-ground.com"}


def test_a04_includes_explicit_port_4280_and_no_duplicate_service_assets(monkeypatch):
    class FakeProber:
        def is_open(self, ip_address, port, timeout):
            return port in {80, 443, 4280}

        def grab_banner(self, ip_address, port, timeout):
            return "nginx/1.31.10"

    from app.scanners.recon.dns_safety import ResolvedDestination

    monkeypatch.setattr(
        "app.scanners.recon.port_scanning.resolve_public_destination",
        lambda host: ResolvedDestination(hostname=host, addresses=("93.184.216.34",)),
    )

    ctx = AgentExecutionContext(
        scan_id="scan-a04-fix",
        target="https://pentest-ground.com:4280/",
        target_type="url",
        authorized_value="https://pentest-ground.com:4280/",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )
    res = PortScanningAgent(prober=FakeProber(), enable_external_tool=False).execute(ctx)
    assert res.success is True
    open_ports = [c for c in res.asset_candidates if c.asset_type == "open_port"]
    assert {c.metadata["port"] for c in open_ports} == {80, 443, 4280}
    assert all(c.metadata["state"] == "open" and c.metadata["protocol"] == "tcp" for c in open_ports)
    # Must not emit separate "service" asset per port
    assert [c for c in res.asset_candidates if c.asset_type == "service"] == []
    live = [c for c in res.asset_candidates if c.asset_type == "live_host"]
    assert any(":4280/" in c.value for c in live)


def test_a05_local_site_parses_all_html_elements_robots_sitemap_and_skips_logout():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    '<base href="/app/">'
                    '<a href="items?sort=asc">Items</a>'
                    '<area href="map-area">'
                    '<iframe src="embed?id=5"></iframe>'
                    '<meta http-equiv="refresh" content="0;url=welcome">'
                    '<a href="/logout">Logout</a>'
                    '<a href="/account/delete">Delete</a>'
                ),
            )
        if req.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /secret-panel\n")
        if req.url.path == "/sitemap.xml":
            return httpx.Response(200, text="<urlset><url><loc>/docs/v1</loc></url></urlset>")
        if req.url.path == "/app/welcome":
            return httpx.Response(302, headers={"location": "/login"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>ok</html>")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    ctx = AgentExecutionContext(
        scan_id="scan-a05-local",
        target="local.example.com",
        target_type="domain",
        authorized_value="local.example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )
    res = WebCrawlingAgent(client_factory=factory, max_depth=2, enable_external_tool=False).execute(ctx)
    assert res.success is True
    vals = {c.value for c in res.asset_candidates}
    assert "https://local.example.com/app/items?sort=asc" in vals
    assert "https://local.example.com/app/map-area" in vals
    assert "https://local.example.com/app/embed?id=5" in vals
    assert "https://local.example.com/app/welcome" in vals
    assert "https://local.example.com/secret-panel" in vals
    assert "https://local.example.com/docs/v1" in vals
    assert "https://local.example.com/logout" not in vals
    assert "https://local.example.com/account/delete" not in vals
    assert res.metadata["login_redirect_detected"] is True


def test_a07_fails_loudly_on_missing_wordlist_and_reports_204_with_size():
    ctx = AgentExecutionContext(
        scan_id="scan-a07-missing-wl",
        target="https://local.example.com/",
        target_type="url",
        authorized_value="https://local.example.com/",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        metadata={"wordlist_path": "/nonexistent/penturion-missing-wl.txt"},
    )
    fail_res = DirectoryDiscoveryAgent(enable_external_tool=False).execute(ctx)
    assert fail_res.success is False
    assert "does not exist" in (fail_res.error or "")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/health":
            return httpx.Response(204, content=b"")
        if req.url.path == "/admin":
            return httpx.Response(403, text="Forbidden")
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)
    ok_ctx = AgentExecutionContext(
        scan_id="scan-a07-ok",
        target="local.example.com",
        target_type="domain",
        authorized_value="local.example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )
    ok_res = DirectoryDiscoveryAgent(
        client_factory=factory,
        paths=("/health", "/admin"),
        enable_external_tool=False,
    ).execute(ok_ctx)
    assert ok_res.success is True
    by_val = {c.value: c for c in ok_res.asset_candidates}
    assert by_val["https://local.example.com/health"].metadata["status_code"] == 204
    assert by_val["https://local.example.com/admin"].metadata["status_code"] == 403
    assert ok_res.metadata["word_count"] == 2


def test_a09_collects_modulepreload_query_js_hashes_and_inline_count():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    '<link rel="modulepreload" href="/assets/app.js?v=2">'
                    "<script>const x = '/api/inline-check';</script>"
                ),
            )
        if req.url.path == "/assets/app.js":
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text="fetch('/api/v1/users');",
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)
    ctx = AgentExecutionContext(
        scan_id="scan-a09-fix",
        target="local.example.com",
        target_type="domain",
        authorized_value="local.example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
    )
    res = JavaScriptDiscoveryAgent(client_factory=factory).execute(ctx)
    assert res.success is True
    js_assets = [c for c in res.asset_candidates if c.asset_type == "javascript_asset" and not c.metadata.get("inline")]
    assert len(js_assets) == 1
    assert js_assets[0].value == "https://local.example.com/assets/app.js?v=2"
    assert len(js_assets[0].metadata["sha256"]) == 64
    assert js_assets[0].metadata["content_length"] > 0
    assert res.metadata["external_js_count"] == 1
    assert res.metadata["inline_scripts_count"] == 1


def test_a06_a12_a13_a15_a16_output_quality():
    # A06 merges PHP with PHP/8.6.0 and drops Script / X-Powered-By
    def tech_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Server": "nginx/1.31.10",
                "X-Powered-By": "PHP/8.6.0",
                "Set-Cookie": "PHPSESSID=0b46secretvalue1234; Path=/",
            },
            text="<html><body>ok</body></html>",
        )

    a06_res = TechnologyFingerprintingAgent(
        client_factory=lambda t: httpx.Client(transport=httpx.MockTransport(tech_handler), timeout=t),
        enable_external_tool=False,
    ).execute(
        AgentExecutionContext(
            scan_id="scan-a06",
            target="https://local.example.com/",
            target_type="url",
            authorized_value="https://local.example.com/",
            timeout_seconds=30,
            cancel_event=Event(),
            request_limiter=FakeLimiter(),
        )
    )
    assert a06_res.success is True
    vals = {c.value for c in a06_res.asset_candidates}
    assert "PHP/8.6.0" in vals
    assert "PHP" not in vals
    assert "Script" not in vals
    assert "X-Powered-By" not in vals

    # A15 masks cookie value completely (no "0b46...")
    a15_res = CookieSecurityAgent(
        client_factory=lambda t: httpx.Client(transport=httpx.MockTransport(tech_handler), timeout=t)
    ).execute(
        AgentExecutionContext(
            scan_id="scan-a15",
            target="https://local.example.com/",
            target_type="url",
            authorized_value="https://local.example.com/",
            timeout_seconds=30,
            cancel_event=Event(),
            request_limiter=FakeLimiter(),
        )
    )
    assert a15_res.success is True
    assert len(a15_res.findings) >= 1
    assert "0b46" not in str(a15_res.findings)
    assert "PHPSESSID=[REDACTED]" in str(a15_res.findings)

    # A12 reports TLS cert & protocol in metadata even with no findings
    class FakeTLS:
        def inspect(self, hostname, port, timeout):
            return TLSProbeInfo(
                protocol_version="TLSv1.3",
                cipher_name="TLS_AES_256_GCM_SHA384",
                not_after=datetime(2028, 1, 1, tzinfo=timezone.utc),
            )

    a12_res = TLSConfigurationAgent(inspector=FakeTLS(), enable_external_tool=False).execute(
        AgentExecutionContext(
            scan_id="scan-a12",
            target="https://local.example.com/",
            target_type="url",
            authorized_value="https://local.example.com/",
            timeout_seconds=30,
            cancel_event=Event(),
            request_limiter=FakeLimiter(),
        )
    )
    assert a12_res.success is True
    assert a12_res.metadata["tls_certificates"][0]["protocol_version"] == "TLSv1.3"

    # A16 reports allowed methods even when safe
    def opt_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Allow": "GET, HEAD, OPTIONS"})

    a16_res = HTTPMethodAnalysisAgent(
        client_factory=lambda t: httpx.Client(transport=httpx.MockTransport(opt_handler), timeout=t)
    ).execute(
        AgentExecutionContext(
            scan_id="scan-a16",
            target="https://local.example.com/",
            target_type="url",
            authorized_value="https://local.example.com/",
            timeout_seconds=30,
            cancel_event=Event(),
            request_limiter=FakeLimiter(),
        )
    )
    assert a16_res.success is True
    assert a16_res.metadata["allowed_methods"]["https://local.example.com/"] == ["GET", "HEAD", "OPTIONS"]

    # A13 reports checked_products even with 0 CVE matches
    a13_res = CVEDetectionAgent(enable_external_tool=False).execute(
        AgentExecutionContext(
            scan_id="scan-a13",
            target="https://local.example.com/",
            target_type="url",
            authorized_value="https://local.example.com/",
            timeout_seconds=30,
            cancel_event=Event(),
            request_limiter=FakeLimiter(),
            discovered_assets=(
                DiscoveredAsset(
                    value="nginx/99.99.99",
                    asset_type="technology",
                    source_agent="A06",
                    discovered_at=datetime.now(timezone.utc),
                    scope_status="in_scope",
                ),
            ),
        )
    )
    assert a13_res.success is True
    assert a13_res.metadata["checked_products"] == ["nginx/99.99.99"]
