"""Unit tests for A07 Directory Discovery (ffuf adapter & soft-404 Python fallback)."""

from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.recon.directory_discovery import DirectoryDiscoveryAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context():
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
        scan_id="scan-dir-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a07_python_fallback_filters_soft404_and_finds_real_dirs():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/admin":
            return httpx.Response(403, text="Forbidden")
        if req.url.path == "/api/v1":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text='{"status":"ok"}',
            )
        # Catch-all HTML soft-404 for canary and all other paths
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<!doctype html><html><body>Page not found</body></html>",
        )

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = DirectoryDiscoveryAgent(
        client_factory=factory,
        paths=("/admin", "/api/v1", "/nonexistent-dir"),
        enable_external_tool=False,
    ).execute(make_context())

    assert result.success is True
    found_paths = {c.metadata["path"] for c in result.asset_candidates}
    assert found_paths == {"/admin", "/api/v1"}
    assert all(c.metadata["source"] == "python" for c in result.asset_candidates)
