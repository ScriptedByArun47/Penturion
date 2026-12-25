"""Unit tests for TokenBucketRequestLimiter and UserSettings tool rate limits."""

from datetime import datetime, timezone
from threading import Event

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cve_detection import CVEDetectionAgent
from app.scanners.rate_limiter import TokenBucketRequestLimiter
from app.scanners.recon import directory_discovery, web_crawling
from app.scanners.recon.directory_discovery import DirectoryDiscoveryAgent
from app.scanners.recon.web_crawling import WebCrawlingAgent


def test_token_bucket_limiter_enforces_burst_and_timeout():
    limiter = TokenBucketRequestLimiter(requests_per_second=2, max_concurrent_per_host=5)

    assert limiter.acquire("example.com", timeout=0.0) is True
    assert limiter.acquire("example.com", timeout=0.0) is True
    # Burst capacity (2) exhausted; non-blocking acquire must return False
    assert limiter.acquire("example.com", timeout=0.0) is False

    limiter.release("example.com")
    limiter.release("example.com")


def test_token_bucket_limiter_enforces_concurrency_cap():
    limiter = TokenBucketRequestLimiter(requests_per_second=50, max_concurrent_per_host=1)

    assert limiter.acquire("example.com", timeout=0.0) is True
    assert limiter.acquire("example.com", timeout=0.0) is False

    limiter.release("example.com")
    assert limiter.acquire("example.com", timeout=0.05) is True
    limiter.release("example.com")


def _make_context(rps: int = 7, timeout_sec: int = 19) -> AgentExecutionContext:
    asset = DiscoveredAsset(
        value="https://app.example.com/",
        asset_type="live_host",
        source_agent="A03",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )
    return AgentExecutionContext(
        scan_id="scan-rate-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=TokenBucketRequestLimiter(requests_per_second=rps),
        discovered_assets=(asset,),
        metadata={
            "requests_per_second": rps,
            "http_timeout_seconds": timeout_sec,
            "retries": 2,
        },
    )


def test_ffuf_katana_nuclei_receive_settings_rate_limit(monkeypatch):
    monkeypatch.delenv("PENTURION_DISABLE_EXTERNAL_TOOLS", raising=False)
    seen_cmds: list[list[str]] = []

    class FakeProc:
        returncode = 1
        stdout = ""

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return FakeProc()

    monkeypatch.setattr(directory_discovery, "resolve_tool_binary", lambda name: "/usr/bin/ffuf")
    monkeypatch.setattr(directory_discovery.subprocess, "run", fake_run)
    DirectoryDiscoveryAgent(
        enable_external_tool=True,
    )._run_ffuf("https://app.example.com/", _make_context(rps=7, timeout_sec=19), 30.0)

    monkeypatch.setattr(web_crawling, "resolve_tool_binary", lambda name: "/usr/bin/katana")
    monkeypatch.setattr(web_crawling.subprocess, "run", fake_run)
    WebCrawlingAgent(enable_external_tool=True).execute(_make_context(rps=7, timeout_sec=19))

    monkeypatch.setattr("app.scanners.checks.cve_detection.resolve_tool_binary", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("app.scanners.checks.cve_detection.subprocess.run", fake_run)
    CVEDetectionAgent(enable_external_tool=True).execute(_make_context(rps=7, timeout_sec=19))

    assert len(seen_cmds) == 3
    ffuf_cmd, katana_cmd, nuclei_cmd = seen_cmds
    assert ffuf_cmd[ffuf_cmd.index("-rate") + 1] == "7"
    assert ffuf_cmd[ffuf_cmd.index("-timeout") + 1] == "19"
    assert katana_cmd[katana_cmd.index("-rl") + 1] == "7"
    assert katana_cmd[katana_cmd.index("-timeout") + 1] == "19"
    assert nuclei_cmd[nuclei_cmd.index("-rate-limit") + 1] == "7"
    assert nuclei_cmd[nuclei_cmd.index("-timeout") + 1] == "19"
