"""Unit and integration tests for A18 SQLInjectionDetectionAgent.

Includes a local deliberately vulnerable FastAPI + SQLite application for
end-to-end positive and negative integration testing.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from threading import Event
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.testclient import TestClient

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.sql_injection import SQLInjectionDetectionAgent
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
    target: str = "example.com",
    authorized_value: str = "example.com",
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
        scan_id="scan-sqli-test",
        target=target,
        target_type="domain",
        authorized_value=authorized_value,
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=tuple(assets),
        metadata={"auth_headers": auth_headers} if auth_headers else {},
    )


def _build_vulnerable_app() -> FastAPI:
    """Create a local deliberately vulnerable FastAPI + SQLite app for integration tests."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users (id, username, role) VALUES (1, 'alice', 'admin'), (2, 'bob', 'user')")
    conn.commit()

    app = FastAPI()

    @app.get("/vuln/error")
    def vuln_error(id: str = "1"):
        try:
            row = conn.execute(f"SELECT username FROM users WHERE id = {id}").fetchone()
            return {"user": row[0] if row else None}
        except sqlite3.OperationalError as exc:
            return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)

    @app.get("/vuln/boolean")
    def vuln_boolean(id: str = "1"):
        try:
            rows = conn.execute(f"SELECT username, role FROM users WHERE id = {id}").fetchall()
            if rows:
                return {"found": True, "username": rows[0][0], "role": rows[0][1], "details": "active account record"}
            return {"found": False}
        except sqlite3.OperationalError:
            return {"found": False}

    @app.post("/vuln/login")
    async def vuln_login(request: Request):
        raw = (await request.body()).decode("utf-8", errors="replace")
        username = parse_qs(raw).get("username", ["alice"])[0]
        try:
            row = conn.execute(
                f"SELECT id, role FROM users WHERE username = '{username}'"
            ).fetchone()
            if row:
                return {"authenticated": True, "role": row[1], "profile": "full-dashboard-access"}
            return {"authenticated": False}
        except sqlite3.OperationalError as exc:
            return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)

    @app.post("/vuln/json-search")
    async def vuln_json_search(request: Request):
        payload = await request.json()
        q = str(payload.get("query", ""))
        try:
            rows = conn.execute(f"SELECT username FROM users WHERE username = '{q}'").fetchall()
            return JSONResponse({"matches": [r[0] for r in rows]})
        except sqlite3.OperationalError as exc:
            return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)

    @app.get("/safe/users")
    def safe_users(id: str = "1"):
        row = conn.execute("SELECT username FROM users WHERE id = ?", (id,)).fetchone()
        return {"user": row[0] if row else None}

    @app.get("/safe/auth-only")
    def safe_auth_only(request: Request, id: str = "1"):
        if request.headers.get("Authorization") != "Bearer valid-session":
            return PlainTextResponse("Unauthorized", status_code=401)
        try:
            row = conn.execute(f"SELECT username FROM users WHERE id = {id}").fetchone()
            return {"user": row[0] if row else None}
        except sqlite3.OperationalError as exc:
            return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)

    return app


# ---------------------------------------------------------------------------
# Integration tests against local deliberately vulnerable FastAPI + SQLite app
# ---------------------------------------------------------------------------


def test_integration_detects_error_boolean_post_and_json_sqli_on_local_app():
    app = _build_vulnerable_app()
    factory = lambda timeout: TestClient(app, base_url="https://app.example.com")

    ctx = make_context(
        (
            "https://app.example.com/vuln/error?id=1",
            "https://app.example.com/vuln/boolean?id=1",
            (
                "https://app.example.com/vuln/login",
                {"method": "POST", "form_params": ["username"], "default_values": {"username": "alice"}},
            ),
            (
                "https://app.example.com/vuln/json-search",
                {
                    "method": "POST",
                    "openapi_path": "/vuln/json-search",
                    "form_params": ["query"],
                    "default_values": {"query": "alice"},
                },
            ),
            "https://app.example.com/safe/users?id=1",
        )
    )

    result = SQLInjectionDetectionAgent(client_factory=factory).execute(ctx)

    assert result.success is True
    assert result.agent_id == "A18"

    by_path = {f.evidence["url"].split("?")[0].split("app.example.com")[-1]: f for f in result.findings}
    assert "/vuln/error" in by_path
    assert by_path["/vuln/error"].severity == "high"
    assert by_path["/vuln/error"].evidence["detection_type"] == "error_based"
    assert by_path["/vuln/error"].evidence["confidence"] == "high"
    assert "http_request" in by_path["/vuln/error"].evidence
    assert "http_response" in by_path["/vuln/error"].evidence

    assert "/vuln/boolean" in by_path
    assert by_path["/vuln/boolean"].evidence["detection_type"] == "boolean_blind"
    assert by_path["/vuln/boolean"].severity == "high"

    assert "/vuln/login" in by_path
    assert by_path["/vuln/login"].evidence["method"] == "POST"
    assert by_path["/vuln/login"].evidence["detection_type"] == "error_based"

    assert "/vuln/json-search" in by_path
    assert by_path["/vuln/json-search"].evidence["method"] == "POST"
    assert "application/json" in by_path["/vuln/json-search"].evidence["http_request"]

    # Negative check: parameterized SQLite endpoint must NOT be flagged
    assert "/safe/users" not in by_path


def test_integration_reuses_session_auth_headers():
    app = _build_vulnerable_app()
    factory = lambda timeout: TestClient(app, base_url="https://app.example.com")

    unauth_res = SQLInjectionDetectionAgent(client_factory=factory).execute(
        make_context(("https://app.example.com/safe/auth-only?id=1",))
    )
    assert unauth_res.success is True
    assert unauth_res.findings == ()

    auth_res = SQLInjectionDetectionAgent(client_factory=factory).execute(
        make_context(
            ("https://app.example.com/safe/auth-only?id=1",),
            auth_headers={"Authorization": "Bearer valid-session"},
        )
    )
    assert auth_res.success is True
    assert len(auth_res.findings) == 1
    assert auth_res.findings[0].evidence["detection_type"] == "error_based"
    assert "[REDACTED]" in auth_res.findings[0].evidence["http_request"]


# ---------------------------------------------------------------------------
# Unit tests: time-based anomaly, false-positive reduction, scope & registry
# ---------------------------------------------------------------------------


def test_time_based_sqli_detected_when_repeatable_and_control_is_fast():
    fake_now = [0.0]

    def fake_clock() -> float:
        return fake_now[0]

    def handler(req: httpx.Request) -> httpx.Response:
        id_val = req.url.params.get("id", "")
        if "SLEEP(2)" in id_val:
            fake_now[0] += 2.1
        else:
            fake_now[0] += 0.05
        return httpx.Response(200, text="Item #1")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = SQLInjectionDetectionAgent(
        client_factory=factory,
        time_delay_seconds=2.0,
        clock=fake_clock,
    ).execute(make_context(("https://app.example.com/item?id=1",)))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.severity == "high"
    assert f.evidence["detection_type"] == "time_based"
    assert f.evidence["confidence"] == "medium"
    assert len(f.evidence["probe_latencies_s"]) == 2
    assert all(lat >= 2.0 for lat in f.evidence["probe_latencies_s"])


def test_time_based_sqli_ignores_transient_single_latency_spike():
    fake_now = [0.0]
    sleep_hits = [0]

    def fake_clock() -> float:
        return fake_now[0]

    def handler(req: httpx.Request) -> httpx.Response:
        id_val = req.url.params.get("id", "")
        if "SLEEP(2)" in id_val:
            sleep_hits[0] += 1
            # Only the very first probe has a transient spike; repeatability check is fast
            fake_now[0] += 2.2 if sleep_hits[0] == 1 else 0.05
        else:
            fake_now[0] += 0.05
        return httpx.Response(200, text="Item #1")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = SQLInjectionDetectionAgent(
        client_factory=factory,
        time_delay_seconds=2.0,
        clock=fake_clock,
    ).execute(make_context(("https://app.example.com/item?id=1",)))

    assert result.success is True
    assert result.findings == ()


def test_negative_ignores_preexisting_db_error_in_baseline_and_unstable_pages():
    call_count = [0]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/preexisting-error":
            return httpx.Response(
                200,
                text="Static docs mentioning SQLSTATE[42000] example",
            )
        if req.url.path == "/unstable":
            call_count[0] += 1
            return httpx.Response(200, text="X" * (100 * call_count[0]))
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = SQLInjectionDetectionAgent(client_factory=factory).execute(
        make_context(
            (
                "https://app.example.com/preexisting-error?q=hello",
                "https://app.example.com/unstable?id=1",
                "https://evil.other.com/vuln?id=1",
                "https://app.example.com/logout?id=1",
            )
        )
    )

    assert result.success is True
    assert result.findings == ()


def test_respects_cancellation_and_registry_wiring():
    assert "A18" in AGENT_REGISTRY
    assert AGENT_REGISTRY["A18"].enabled is True
    orch = AgentOrchestrator()
    assert "A18" in orch.executor.implementations

    ctx = make_context(("https://app.example.com/item?id=1",))
    ctx.cancel_event.set()
    with pytest.raises(AgentExecutionCancelled):
        SQLInjectionDetectionAgent().execute(ctx)


def test_sqlmap_output_parser_and_deduplication():
    sample_sqlmap_stdout = """
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1234=1234

    Type: error-based
    Title: MySQL >= 5.0 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (FLOOR)
    Payload: id=1 AND (SELECT 1234 FROM(SELECT COUNT(*),CONCAT(0x71,(SELECT (ELT(1234=1234,1))),0x71,FLOOR(RAND(0)*2))x FROM INFORMATION_SCHEMA.PLUGINS GROUP BY x)a)
---
"""
    # HTTP fallback returns safe 200 ok; SQLMap finding should still be returned once (deduped)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    agent = SQLInjectionDetectionAgent(
        client_factory=factory,
        enable_external_tool=True,
        sqlmap_runner=lambda url, method, data, hdrs, timeout: sample_sqlmap_stdout,
    )
    result = agent.execute(make_context(("https://app.example.com/item?id=1",)))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.evidence["detection_tool"] == "sqlmap"
    assert f.evidence["detection_technique"] == "boolean-based blind"
    assert f.evidence["validation_status"] == "confirmed"
    assert f.evidence["category"] == "SQL Injection"
    assert f.evidence["finding_id"].startswith("A18-")
    assert f.evidence["cvss_score"] is not None
    assert result.metadata["external_tool"] == "sqlmap"
    assert result.metadata["external_tool_available"] is True

