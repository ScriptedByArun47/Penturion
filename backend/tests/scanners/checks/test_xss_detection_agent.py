"""Unit and integration tests for A19 XSSDetectionAgent.

Includes a local deliberately vulnerable FastAPI application covering reflected
(HTML, attribute, JavaScript), stored, and DOM-based XSS alongside safe
encoded/JSON negative test cases.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from threading import Event
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.testclient import TestClient

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.xss_detection import (
    BrowserVerificationResult,
    XSSDetectionAgent,
)
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.orchestrator import AgentOrchestrator
from app.scanners.registry import AGENT_REGISTRY


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(
    endpoints: tuple[str | tuple[str, dict], ...] = (),
    *,
    auth_headers: dict[str, str] | None = None,
) -> AgentExecutionContext:
    assets = []
    for item in endpoints:
        if isinstance(item, tuple):
            url, meta = item
        else:
            url, meta = item, {}
        assets.append(
            DiscoveredAsset(
                value=url,
                asset_type="endpoint",
                source_agent="A05",
                discovered_at=datetime.now(timezone.utc),
                scope_status="in_scope",
                metadata=meta,
            )
        )
    return AgentExecutionContext(
        scan_id="scan-xss-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=tuple(assets),
        metadata={"auth_headers": auth_headers} if auth_headers else {},
    )


def _build_vulnerable_xss_app() -> FastAPI:
    """Create a local deliberately vulnerable FastAPI app for XSS integration tests."""
    app = FastAPI()
    stored_comments: list[str] = []

    @app.get("/xss/html", response_class=HTMLResponse)
    def xss_html(q: str = "hello"):
        return f"<html><body><h1>Results for {q}</h1></body></html>"

    @app.get("/xss/attr", response_class=HTMLResponse)
    def xss_attr(name: str = "guest"):
        return f'<html><body><input type="text" name="user" value="{name}"></body></html>'

    @app.get("/xss/js", response_class=HTMLResponse)
    def xss_js(term: str = "test"):
        return f"<html><body><script>var searchTerm = '{term}';</script></body></html>"

    @app.post("/xss/guestbook", response_class=HTMLResponse)
    async def xss_guestbook_post(request: Request):
        raw = (await request.body()).decode("utf-8", errors="replace")
        comment = parse_qs(raw).get("comment", [""])[0]
        stored_comments.append(comment)
        return "<html><body><p>Comment saved.</p></body></html>"

    @app.get("/xss/guestbook", response_class=HTMLResponse)
    def xss_guestbook_get():
        items = "".join(f"<li>{c}</li>" for c in stored_comments)
        return f"<html><body><ul>{items}</ul></body></html>"

    @app.get("/xss/dom", response_class=HTMLResponse)
    def xss_dom():
        return (
            "<html><body><div id='out'></div>"
            "<script>const q = new URLSearchParams(location.search).get('msg');"
            "document.getElementById('out').innerHTML = q;</script></body></html>"
        )

    @app.get("/safe/encoded", response_class=HTMLResponse)
    def safe_encoded(q: str = "hello"):
        escaped = html.escape(q, quote=True)
        return f'<html><body><input value="{escaped}"><p>{escaped}</p></body></html>'

    @app.get("/safe/json")
    def safe_json(q: str = "hello"):
        return JSONResponse({"echo": q})

    @app.get("/xss/auth", response_class=HTMLResponse)
    def xss_auth(request: Request, q: str = "hello"):
        if request.headers.get("Authorization") != "Bearer valid-session":
            return HTMLResponse("Unauthorized", status_code=401)
        return f"<html><body><div>{q}</div></body></html>"

    return app


def test_integration_detects_reflected_stored_and_dom_xss_and_ignores_safe():
    app = _build_vulnerable_xss_app()
    factory = lambda timeout: TestClient(app, base_url="https://app.example.com")

    ctx = make_context(
        (
            "https://app.example.com/xss/html?q=hello",
            "https://app.example.com/xss/attr?name=guest",
            "https://app.example.com/xss/js?term=test",
            (
                "https://app.example.com/xss/guestbook",
                {
                    "method": "POST",
                    "form_params": ["comment"],
                    "view_url": "https://app.example.com/xss/guestbook",
                },
            ),
            "https://app.example.com/xss/dom",
            "https://app.example.com/safe/encoded?q=hello",
            "https://app.example.com/safe/json?q=hello",
        )
    )

    result = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
    ).execute(ctx)

    assert result.success is True
    assert result.agent_id == "A19"

    titles = {f.title: f for f in result.findings}
    assert "Reflected XSS (html_body context) in 'q'" in titles
    assert titles["Reflected XSS (html_body context) in 'q'"].severity == "medium"

    assert "Reflected XSS (attribute context) in 'name'" in titles
    assert titles["Reflected XSS (attribute context) in 'name'"].severity == "high"

    assert "Reflected XSS (javascript context) in 'term'" in titles
    assert titles["Reflected XSS (javascript context) in 'term'"].severity == "high"

    assert "Stored XSS (html_body context) via 'comment'" in titles
    assert titles["Stored XSS (html_body context) via 'comment'"].severity == "high"
    assert titles["Stored XSS (html_body context) via 'comment'"].evidence["xss_type"] == "stored"

    dom_titles = [t for t in titles if t.startswith("DOM-based XSS risk")]
    assert len(dom_titles) == 1
    assert titles[dom_titles[0]].evidence["xss_type"] == "dom"

    # Negative assertions: HTML-encoded & JSON endpoints must NOT be flagged
    flagged_urls = {f.evidence.get("url", "").split("?")[0] for f in result.findings}
    assert "https://app.example.com/safe/encoded" not in flagged_urls
    assert "https://app.example.com/safe/json" not in flagged_urls


def test_integration_reuses_session_auth_and_isolated_browser_validation():
    app = _build_vulnerable_xss_app()
    factory = lambda timeout: TestClient(app, base_url="https://app.example.com")

    class FakeBrowserValidator:
        def __init__(self) -> None:
            self.calls: list[dict] = []

        def verify_xss(self, *, url, method="GET", headers=None, timeout_seconds=10.0):
            self.calls.append({"url": url, "method": method, "headers": headers})
            return BrowserVerificationResult(
                executed=True,
                detail="Confirmed in isolated browser",
                url=url,
            )

    validator = FakeBrowserValidator()
    result = XSSDetectionAgent(
        client_factory=factory,
        browser_validator=validator,
    ).execute(
        make_context(
            ("https://app.example.com/xss/auth?q=hello",),
            auth_headers={"Authorization": "Bearer valid-session"},
        )
    )

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.severity == "high"
    assert f.evidence["browser_verified"] is True
    assert f.evidence["detection_tool"] == "penturion_xss+browser"
    assert f.evidence["category"] == "Cross-Site Scripting (XSS)"
    assert f.evidence["validation_status"] == "confirmed"
    assert f.evidence["cvss_score"] is not None
    assert f.evidence["finding_id"].startswith("A19-")
    assert result.metadata["external_tool"] == "xsstrike"
    assert "[REDACTED]" in f.evidence["http_request"]
    assert len(validator.calls) == 1
    assert validator.calls[0]["headers"] == {"Authorization": "Bearer valid-session"}


def test_negative_skips_out_of_scope_destructive_and_non_html():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            text=f"raw text: {req.url.params.get('q', '')}",
        )

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
    ).execute(
        make_context(
            (
                "https://app.example.com/plain?q=hello",
                "https://evil.other.com/xss?q=hello",
                "https://app.example.com/logout?next=/",
            )
        )
    )

    assert result.success is True
    assert result.findings == ()


def test_respects_cancellation_and_registry_wiring():
    assert "A19" in AGENT_REGISTRY
    assert AGENT_REGISTRY["A19"].enabled is True
    orch = AgentOrchestrator()
    assert "A19" in orch.executor.implementations

    ctx = make_context(("https://app.example.com/xss?q=hello",))
    ctx.cancel_event.set()
    with pytest.raises(AgentExecutionCancelled):
        XSSDetectionAgent(enable_browser_validation=False).execute(ctx)


def test_xsstrike_path_resolution_parser_and_deduplication(monkeypatch):
    from app.scanners.tool_runner import resolve_python_script_tool

    monkeypatch.delenv("PENTURION_DISABLE_EXTERNAL_TOOLS", raising=False)
    resolved = resolve_python_script_tool("XSStrike/xsstrike.py")
    assert resolved is not None
    py_exe, script_path = resolved
    assert py_exe.endswith("python")
    assert script_path.endswith("XSStrike/xsstrike.py")

    sample_stdout = """
[~] Checking for DOM vulnerabilities
[~] Testing parameter: q
[+] Payload: <sVg/oNlOaD=confirm(1)>
[i] Efficiency: 100
[i] Confidence: 10
"""
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    agent = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
        enable_external_tool=True,
        xsstrike_runner=lambda url, method, data, is_json, hdrs, timeout: sample_stdout,
    )
    result = agent.execute(make_context(("https://app.example.com/search?q=hello",)))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.evidence["detection_tool"] == "xsstrike"
    assert f.evidence["parameter"] == "q"
    assert f.evidence["validation_status"] == "confirmed"
    assert f.evidence["xsstrike_efficiency"] == 100
    assert f.evidence["xsstrike_confidence"] == 10
    assert result.metadata["external_tool"] == "xsstrike"
    assert result.metadata["external_tool_available"] is True


def test_a19_scans_a07_directory_assets_for_dom_xss():
    assert "A07" in AGENT_REGISTRY["A19"].dependencies
    assert "directories" in AGENT_REGISTRY["A19"].input_types

    dir_asset = DiscoveredAsset(
        value="https://app.example.com/admin/",
        asset_type="directory",
        source_agent="A07",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/admin/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<script>const q = location.hash; document.getElementById('out').innerHTML = q;</script>",
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    ctx = AgentExecutionContext(
        scan_id="scan-a19-a07-dom",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(dir_asset,),
    )

    result = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
        enable_external_tool=False,
    ).execute(ctx)

    assert result.success is True
    assert any(
        f.evidence.get("xss_type") == "dom" and "/admin/" in f.evidence.get("url", "")
        for f in result.findings
    )


