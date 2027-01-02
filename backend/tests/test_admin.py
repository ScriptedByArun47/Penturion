"""Tests for Admin role, RBAC, redaction, telemetry capture, handoffs, retention, and SSE."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from threading import Event
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import select

from app.core.database import get_db
from app.core.redaction import compress_and_limit, decompress_text, redact_text
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.admin_telemetry import (
    AgentHandoff,
    AgentHttpExchange,
    AgentOutput,
    AuditLog,
)
from app.models.project import Project
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.scanners.registry import get_enabled_agents
from app.services.scan_service import process_next_scan
from app.services.telemetry_service import purge_expired_raw_data, record_http_exchange


def _get_db_session(client):
    gen = client.app.dependency_overrides[get_db]()
    db = next(gen)
    return gen, db


def _seed_roles(client):
    gen, db = _get_db_session(client)
    try:
        tester = User(
            email="tester-rbac@example.com",
            password_hash=hash_password("TesterPass123!"),
            role="user",
            is_active=True,
        )
        reviewer = User(
            email="reviewer-rbac@example.com",
            password_hash=hash_password("ReviewerPass123!"),
            role="reviewer",
            is_active=True,
        )
        admin = User(
            email="admin-rbac@example.com",
            password_hash=hash_password("AdminPass123!"),
            role="admin",
            is_active=True,
        )
        db.add_all([tester, reviewer, admin])
        db.flush()

        project = Project(name="Practice App", owner_id=tester.id)
        db.add(project)
        db.flush()

        target = Target(
            project_id=project.id,
            value="practice.example.com",
            target_type="domain",
            authorization_status="pending",
        )
        db.add(target)
        db.commit()
        db.refresh(tester)
        db.refresh(reviewer)
        db.refresh(admin)
        db.refresh(target)

        return {
            "tester": (tester.id, create_access_token(tester.id)),
            "reviewer": (reviewer.id, create_access_token(reviewer.id)),
            "admin": (admin.id, create_access_token(admin.id)),
            "target_id": target.id,
        }
    finally:
        gen.close()


def test_tester_and_reviewer_get_403_and_anon_gets_401_on_all_admin_routes(client):
    seeded = _seed_roles(client)
    tester_hdr = {"Authorization": f"Bearer {seeded['tester'][1]}"}
    reviewer_hdr = {"Authorization": f"Bearer {seeded['reviewer'][1]}"}
    admin_id = seeded["admin"][0]

    endpoints = [
        ("GET", "/api/v1/admin/dashboard"),
        ("GET", "/api/v1/admin/scans"),
        ("GET", "/api/v1/admin/scans/fake-scan/runs"),
        ("GET", "/api/v1/admin/scans/fake-scan/runs/A01"),
        ("GET", "/api/v1/admin/scans/fake-scan/handoffs"),
        ("GET", "/api/v1/admin/scans/fake-scan/export"),
        ("GET", "/api/v1/admin/scans/fake-scan/stream"),
        ("GET", "/api/v1/admin/users"),
        ("POST", "/api/v1/admin/users/invite"),
        ("PATCH", f"/api/v1/admin/users/{admin_id}/role"),
        ("PATCH", f"/api/v1/admin/users/{admin_id}/status"),
        ("GET", "/api/v1/admin/audit-logs"),
        ("POST", "/api/v1/admin/retention/cleanup"),
    ]

    for method, path in endpoints:
        r_anon = client.request(method, path)
        assert r_anon.status_code == 401, f"{method} {path} expected 401, got {r_anon.status_code}"

        r_tester = client.request(method, path, headers=tester_hdr)
        assert r_tester.status_code == 403, f"{method} {path} expected 403 for tester, got {r_tester.status_code}"

        r_reviewer = client.request(method, path, headers=reviewer_hdr)
        assert r_reviewer.status_code == 403, f"{method} {path} expected 403 for reviewer, got {r_reviewer.status_code}"


def test_admin_cannot_approve_targets_and_last_admin_is_protected(client):
    seeded = _seed_roles(client)
    tester_hdr = {"Authorization": f"Bearer {seeded['tester'][1]}"}
    admin_id, admin_tok = seeded["admin"]
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    # Tester creates an authorization request
    req_res = client.post(
        "/api/v1/authorization-requests",
        headers=tester_hdr,
        json={
            "target_id": seeded["target_id"],
            "evidence_reference": "signed-loa.pdf",
            "requested_scope": '["practice.example.com"]',
            "requested_by": "tester-rbac@example.com",
        },
    )
    assert req_res.status_code == 201, req_res.text
    req_id = req_res.json()["id"]

    # Admin must receive 403 when trying to approve or revoke targets
    approve_res = client.patch(
        f"/api/v1/authorization-requests/{req_id}/review",
        headers=admin_hdr,
        json={"status": "approved", "review_reason": "Verified"},
    )
    assert approve_res.status_code == 403

    revoke_res = client.patch(
        f"/api/v1/authorization-requests/{req_id}/revoke",
        headers=admin_hdr,
    )
    assert revoke_res.status_code == 403

    # Last active admin cannot be demoted or disabled
    demote_res = client.patch(
        f"/api/v1/admin/users/{admin_id}/role",
        headers=admin_hdr,
        json={"role": "tester"},
    )
    assert demote_res.status_code == 409

    disable_res = client.patch(
        f"/api/v1/admin/users/{admin_id}/status",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert disable_res.status_code == 409

    # Inviting a second admin works and logs role_change
    invite_res = client.post(
        "/api/v1/admin/users/invite",
        headers=admin_hdr,
        json={"email": "admin2@example.com", "role": "admin", "password": "SecondAdmin123!"},
    )
    assert invite_res.status_code == 201
    admin2_id = invite_res.json()["id"]

    # Now demoting admin2 succeeds
    ok_demote = client.patch(
        f"/api/v1/admin/users/{admin2_id}/role",
        headers=admin_hdr,
        json={"role": "reviewer"},
    )
    assert ok_demote.status_code == 200
    assert ok_demote.json()["role"] == "reviewer"


def test_secrets_redacted_and_html_kept_raw_and_retention_cleanup(client):
    seeded = _seed_roles(client)
    admin_hdr = {"Authorization": f"Bearer {seeded['admin'][1]}"}

    secret_bearer = "Bearer super-secret-jwt-token-999"
    secret_cookie = "session=secret-cookie-value-888"
    secret_api_key = "api_key=sk_live_secret_777"
    secret_pw = "db_password=MegaSecretPassword123!"
    xss_payload = "<script>window.__xss=1;alert('xss')</script>"

    # Verify redaction + compression + truncation
    raw = f"{secret_bearer}\n{secret_api_key}\n{secret_pw}\n{xss_payload}"
    comp, trunc = compress_and_limit(raw, max_bytes=4096)
    assert comp is not None
    assert trunc is False
    decompressed = decompress_text(comp)
    assert "super-secret-jwt-token-999" not in decompressed
    assert "sk_live_secret_777" not in decompressed
    assert "MegaSecretPassword123!" not in decompressed
    assert "[REDACTED]" in decompressed
    assert xss_payload in decompressed  # HTML preserved as plain text, not executed

    # Verify body truncation flag
    _, big_trunc = compress_and_limit("A" * 500, max_bytes=100)
    assert big_trunc is True

    # Seed a scan with one exchange containing secrets + raw HTML, and an old exchange (>30d)
    gen, db = _get_db_session(client)
    try:
        from app.models.agent_execution import AgentExecution

        scan = Scan(
            target_id=seeded["target_id"],
            requested_by=seeded["tester"][0],
            status="completed",
            scan_type="full",
        )
        db.add(scan)
        db.flush()
        scan_id = scan.id

        db.add(
            AgentExecution(
                scan_id=scan_id,
                agent_id="A08",
                agent_name="Sensitive File Discovery",
                attempt_number=1,
                status="completed",
                findings_count=1,
                assets_discovered=1,
            )
        )
        ex_comp_req, _ = compress_and_limit(f"password={secret_pw}")
        ex_comp_resp, _ = compress_and_limit(f"db_password=TopSecret99\n{xss_payload}")
        db.add(
            AgentHttpExchange(
                scan_id=scan_id,
                agent_id="A08",
                attempt_number=1,
                method="POST",
                url=redact_text("https://practice.example.com/login?token=secret-url-tok"),
                request_headers={"Authorization": "[REDACTED]", "Cookie": "[REDACTED]"},
                request_body_compressed=ex_comp_req,
                request_truncated=False,
                response_status=200,
                response_headers={"Set-Cookie": "[REDACTED]", "Content-Type": "text/html"},
                response_body_compressed=ex_comp_resp,
                response_truncated=False,
                duration_ms=42,
            )
        )
        out_comp, _ = compress_and_limit(f"Found {secret_bearer} and {secret_cookie}")
        db.add(
            AgentOutput(
                scan_id=scan_id,
                agent_id="A08",
                attempt_number=1,
                raw_tool_output_compressed=out_comp,
                raw_output_truncated=False,
                parsed_findings=[{"title": "Env file", "token": "secret-tok-1"}],
            )
        )
        old_comp, _ = compress_and_limit("old data")
        db.add(
            AgentHttpExchange(
                scan_id=scan_id,
                agent_id="A01",
                attempt_number=1,
                method="GET",
                url="https://practice.example.com/",
                request_headers={},
                request_body_compressed=old_comp,
                response_status=200,
                response_headers={},
                response_body_compressed=old_comp,
                created_at=datetime.now(timezone.utc) - timedelta(days=35),
            )
        )
        db.commit()
    finally:
        gen.close()

    # Inspect run detail and export as admin
    detail_res = client.get(f"/api/v1/admin/scans/{scan_id}/runs/A08", headers=admin_hdr)
    assert detail_res.status_code == 200
    body_text = detail_res.text
    assert "TopSecret99" not in body_text
    assert "super-secret-jwt-token-999" not in body_text
    assert "secret-cookie-value-888" not in body_text
    assert "secret-tok-1" not in body_text
    assert "<script>" in body_text  # returned as JSON string data

    export_res = client.get(f"/api/v1/admin/scans/{scan_id}/export", headers=admin_hdr)
    assert export_res.status_code == 200
    assert "TopSecret99" not in export_res.text

    # Audit log must record raw_view and export without secrets
    audit_res = client.get("/api/v1/admin/audit-logs", headers=admin_hdr)
    assert audit_res.status_code == 200
    actions = {item["action"] for item in audit_res.json()["items"]}
    assert "raw_view" in actions
    assert "export" in actions

    # Retention cleanup purges >30d raw data
    cleanup_res = client.post("/api/v1/admin/retention/cleanup?retention_days=30", headers=admin_hdr)
    assert cleanup_res.status_code == 200
    assert cleanup_res.json()["exchanges_deleted"] >= 1


def test_full_practice_scan_captures_all_agents_exchanges_outputs_and_handoffs(client, monkeypatch):
    seeded = _seed_roles(client)
    tester_id, tester_tok = seeded["tester"]
    reviewer_id, reviewer_tok = seeded["reviewer"]
    admin_hdr = {"Authorization": f"Bearer {seeded['admin'][1]}"}
    tester_hdr = {"Authorization": f"Bearer {tester_tok}"}
    reviewer_hdr = {"Authorization": f"Bearer {reviewer_tok}"}

    # Tester requests authorization, reviewer approves
    req_res = client.post(
        "/api/v1/authorization-requests",
        headers=tester_hdr,
        json={
            "target_id": seeded["target_id"],
            "evidence_reference": "practice-loa.pdf",
            "requested_scope": '["practice.example.com"]',
            "requested_by": "tester-rbac@example.com",
        },
    )
    assert req_res.status_code == 201, req_res.text
    auth_req_id = req_res.json()["id"]

    rev_res = client.patch(
        f"/api/v1/authorization-requests/{auth_req_id}/review",
        headers=reviewer_hdr,
        json={"status": "approved", "review_reason": "Signed LOA verified"},
    )
    assert rev_res.status_code == 200

    scan_res = client.post(
        "/api/v1/scans",
        headers=tester_hdr,
        json={
            "target_id": seeded["target_id"],
            "authorization_request_id": auth_req_id,
            "scan_type": "full",
        },
    )
    assert scan_res.status_code == 201
    scan_id = scan_res.json()["id"]

    # Run the real AgentOrchestrator pipeline against fast mocked network/tool boundaries
    from app.scanners.agent_context import AssetCandidate
    from app.scanners.agent_result import AgentResult
    from app.scanners.base import ScanFinding

    def fake_execute(self, context):
        aid = getattr(self, "agent_id", "A00")
        record_http_exchange(
            method="GET",
            url=f"https://practice.example.com/probe/{aid}?api_key=leak123",
            request_headers={"Authorization": "Bearer secret-agent-tok"},
            request_body="",
            response_status=200,
            response_headers={"Set-Cookie": "sid=secret-sid"},
            response_body=f"<html>Agent {aid} ok</html>",
            duration_ms=12,
        )
        cands = ()
        if aid == "A01":
            cands = (AssetCandidate(value="app.practice.example.com", asset_type="subdomain"),)
        elif aid == "A03":
            cands = (AssetCandidate(value="https://app.practice.example.com/", asset_type="live_host"),)
        elif aid == "A05":
            cands = (AssetCandidate(value="https://app.practice.example.com/search?q=1", asset_type="endpoint"),)
        elif aid == "A06":
            cands = (AssetCandidate(value="nginx/1.18.0", asset_type="technology"),)
        elif aid == "A07":
            cands = (AssetCandidate(value="https://app.practice.example.com/admin/", asset_type="directory"),)
        elif aid == "A09":
            cands = (AssetCandidate(value="https://app.practice.example.com/app.js", asset_type="javascript"),)
        return AgentResult(
            agent_id=aid,
            success=True,
            asset_candidates=cands,
            findings=(
                ScanFinding(
                    title=f"Sample check from {aid}",
                    severity="low",
                    description="Practice check finding",
                    evidence={"url": f"https://practice.example.com/{aid}"},
                    remediation="Review configuration.",
                ),
            )
            if aid in {"A11", "A19"}
            else (),
        )

    from app.scanners.orchestrator import build_default_agent_implementations

    impls = build_default_agent_implementations()
    for impl in impls.values():
        monkeypatch.setattr(type(impl), "execute", fake_execute)

    gen, db = _get_db_session(client)
    try:
        processed = process_next_scan(db)
        assert processed is not None
        assert processed.status == "completed"
    finally:
        gen.close()

    # Check all enabled agents ran and have exchanges + outputs
    runs_res = client.get(f"/api/v1/admin/scans/{scan_id}/runs?page_size=100", headers=admin_hdr)
    assert runs_res.status_code == 200
    run_items = runs_res.json()["items"]
    expected_ids = {a.agent_id for a in get_enabled_agents()}
    assert {r["agent_id"] for r in run_items} == expected_ids
    assert all(r["exchanges_count"] >= 1 for r in run_items)

    # Check handoffs recorded (e.g. A01 -> A02, A03 -> A05, A05 -> A08/A09/A17/A18/A19)
    handoffs_res = client.get(f"/api/v1/admin/scans/{scan_id}/handoffs?page_size=100", headers=admin_hdr)
    assert handoffs_res.status_code == 200
    pairs = {(h["source_agent"], h["target_agent"]) for h in handoffs_res.json()["items"]}
    assert ("A01", "A02") in pairs
    assert ("A03", "A05") in pairs
    assert ("A05", "A09") in pairs
    assert ("A05", "A19") in pairs

    # Verify secrets were redacted in captured exchanges
    detail_a05 = client.get(f"/api/v1/admin/scans/{scan_id}/runs/A05", headers=admin_hdr)
    assert detail_a05.status_code == 200
    assert "secret-agent-tok" not in detail_a05.text
    assert "secret-sid" not in detail_a05.text
    assert "leak123" not in detail_a05.text

    # Verify SSE stream works for admin
    stream_res = client.get(f"/api/v1/admin/scans/{scan_id}/stream", headers=admin_hdr)
    assert stream_res.status_code == 200
    assert "event: telemetry" in stream_res.text
