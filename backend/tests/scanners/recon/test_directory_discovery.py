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


def test_a07_loads_custom_wordlist_and_feeds_a08(tmp_path):
    from app.scanners.checks.sensitive_file_discovery import SensitiveFileDiscoveryAgent

    wl = tmp_path / "custom_dirs.txt"
    wl.write_text("# comment\nportal\nsecret-admin\n", encoding="utf-8")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/secret-admin":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="Admin")
        if req.url.path == "/secret-admin/.env":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="SECRET_KEY=prod123456\n")
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    a07_res = DirectoryDiscoveryAgent(
        client_factory=factory,
        enable_external_tool=False,
        wordlist_path=str(wl),
    ).execute(make_context())

    assert a07_res.success is True
    assert any(c.value == "https://app.example.com/secret-admin" for c in a07_res.asset_candidates)

    dir_assets = tuple(
        DiscoveredAsset(
            value=c.value,
            asset_type=c.asset_type,
            source_agent="A07",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata=dict(c.metadata),
        )
        for c in a07_res.asset_candidates
    )
    ctx_a08 = AgentExecutionContext(
        scan_id="scan-dir-a08",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=dir_assets,
    )
    a08_res = SensitiveFileDiscoveryAgent(client_factory=factory).execute(ctx_a08)
    assert a08_res.success is True
    assert any(f.evidence["url"] == "https://app.example.com/secret-admin/.env" for f in a08_res.findings)
