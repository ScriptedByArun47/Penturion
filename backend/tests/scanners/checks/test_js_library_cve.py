"""Unit tests for A09 -> A13 versioned JS library fingerprinting and CVE correlation."""

from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cve_detection import CVEDetectionAgent
from app.scanners.recon.javascript_discovery import JavaScriptDiscoveryAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(extra_assets=()):
    assets = (
        DiscoveredAsset(
            value="https://app.example.com/",
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        *extra_assets,
    )
    return AgentExecutionContext(
        scan_id="scan-js-lib-cve",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a09_emits_versioned_js_libraries_and_a13_detects_cves():
    html = (
        '<script src="/static/vendor/jquery-3.4.1.min.js"></script>'
        '<script src="/static/vendor/bundle.js"></script>'
    )

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=html)
        if req.url.path == "/static/vendor/jquery-3.4.1.min.js":
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text="/*! jQuery v3.4.1 | (c) JS Foundation */",
            )
        if req.url.path == "/static/vendor/bundle.js":
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text="/** @license Lodash 4.17.15 */\nconsole.log('ready');",
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    a09_res = JavaScriptDiscoveryAgent(client_factory=factory).execute(make_context())
    assert a09_res.success is True

    tech_candidates = [c for c in a09_res.asset_candidates if c.asset_type == "technology"]
    tech_values = {c.value for c in tech_candidates}
    assert "jQuery/3.4.1" in tech_values
    assert "Lodash/4.17.15" in tech_values

    discovered = tuple(
        DiscoveredAsset(
            value=c.value,
            asset_type=c.asset_type,
            source_agent="A09",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata=dict(c.metadata),
        )
        for c in tech_candidates
    )

    a13_res = CVEDetectionAgent(enable_external_tool=False).execute(
        make_context(extra_assets=discovered)
    )
    assert a13_res.success is True
    titles = " | ".join(f.title for f in a13_res.findings)
    assert "CVE-2020-11022" in titles
    assert "CVE-2021-23337" in titles


def test_a13_ignores_patched_js_library_versions():
    patched = (
        DiscoveredAsset(
            value="jQuery/3.7.1",
            asset_type="technology",
            source_agent="A09",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        DiscoveredAsset(
            value="Lodash/4.17.21",
            asset_type="technology",
            source_agent="A09",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
    )

    a13_res = CVEDetectionAgent(enable_external_tool=False).execute(
        make_context(extra_assets=patched)
    )
    assert a13_res.success is True
    assert a13_res.findings == ()
