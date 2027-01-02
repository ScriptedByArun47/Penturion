import pytest

from app.core.database import get_db
from app.models.target import Target
from app.models.scan import Scan
from fastapi.testclient import TestClient

from app.main import app


def test_create_scan_requires_approved_target(auth_client, target_id):
    from tests.test_scan_lifecycle import (
        create_approved_authorization,
    )

    authorization_request_id = create_approved_authorization(
        auth_client,
        target_id,
    )

    # A genuinely pending request must not authorize a scan.
    db_generator = auth_client.app.dependency_overrides[get_db]()
    db = next(db_generator)

    try:
        target = db.get(Target, target_id)
        assert target is not None

        target.authorization_status = "pending"
        db.commit()
    finally:
        db_generator.close()

    response = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "authorization_request_id": authorization_request_id,
            "scan_type": "web",
        },
    )

    assert response.status_code == 403
    assert "approved" in response.json()["detail"].lower()


def test_create_scan_for_approved_target(auth_client, target_id):
    from tests.test_scan_lifecycle import (
        create_approved_authorization,
    )

    authorization_request_id = create_approved_authorization(
        auth_client,
        target_id,
    )

    response = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "authorization_request_id": authorization_request_id,
            "scan_type": "web",
        },
    )

    assert response.status_code == 201, response.text

    data = response.json()
    assert data["target_id"] == target_id
    assert data["status"] == "queued"
    assert data["scan_type"] == "web"


def test_create_scan_rejects_unsupported_type(auth_client, target_id):
    response = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "scan_type": "network",
        },
    )

    assert response.status_code == 422


def test_create_scan_requires_authentication(client, target_id):
    # Create a separate client without authentication headers.
    with TestClient(app) as anonymous_client:
        response = anonymous_client.post(
            "/api/v1/scans",
            json={
                "target_id": target_id,
                "scan_type": "web",
            },
        )

    assert response.status_code == 401


def test_cancel_queued_scan_endpoint(auth_client, target_id):
    from tests.test_scan_lifecycle import create_queued_scan

    scan_id = create_queued_scan(auth_client, target_id)

    response = auth_client.post(
        f"/api/v1/scans/{scan_id}/cancel"
    )

    assert response.status_code == 200, response.text

    data = response.json()
    assert data["status"] == "cancelled"
    assert data["cancel_requested_at"] is not None
    assert data["completed_at"] is not None


def test_cancel_running_scan_endpoint(auth_client, target_id):
    from tests.test_scan_lifecycle import (
        create_queued_scan,
        get_test_db,
        get_user_id,
    )
    from app.services.scan_service import claim_next_scan

    scan_id = create_queued_scan(auth_client, target_id)

    db_generator, db = get_test_db(auth_client)
    try:
        running = claim_next_scan(db, worker_id="api-test-worker")
        assert running is not None
        assert running.id == scan_id
    finally:
        db_generator.close()

    response = auth_client.post(
        f"/api/v1/scans/{scan_id}/cancel"
    )

    assert response.status_code == 200, response.text

    data = response.json()
    assert data["status"] == "running"
    assert data["cancel_requested_at"] is not None


def test_user_cannot_cancel_another_users_scan(
    auth_client, second_auth_client, target_id
):
    from tests.test_scan_lifecycle import create_queued_scan

    scan_id = create_queued_scan(auth_client, target_id)

    response = second_auth_client.post(
        f"/api/v1/scans/{scan_id}/cancel"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Scan not found"


@pytest.mark.parametrize("terminal_status", ["completed", "failed"])
def test_terminal_scan_cancellation_returns_conflict(
    auth_client, target_id, terminal_status
):
    from tests.test_scan_lifecycle import (
        create_queued_scan,
        get_test_db,
        get_user_id,
    )
    from app.services.scan_service import transition_scan

    scan_id = create_queued_scan(auth_client, target_id)
    owner_id = get_user_id(
        auth_client, "targets-reviewer@example.com"
    )

    db_generator, db = get_test_db(auth_client)
    try:
        transition_scan(db, scan_id, owner_id, "running")

        if terminal_status == "failed":
            transition_scan(
                db,
                scan_id,
                owner_id,
                "failed",
                error_message="Test failure",
            )
        else:
            transition_scan(
                db, scan_id, owner_id, "completed"
            )
    finally:
        db_generator.close()

    response = auth_client.post(
        f"/api/v1/scans/{scan_id}/cancel"
    )

    assert response.status_code == 409
    assert "cannot cancel" in response.json()["detail"].lower()


def test_cancel_nonexistent_scan_returns_404(auth_client):
    response = auth_client.post(
        "/api/v1/scans/00000000-0000-0000-0000-000000000000/cancel"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Scan not found"


def test_repeated_cancel_endpoint_is_idempotent(auth_client, target_id):
    from tests.test_scan_lifecycle import create_queued_scan

    scan_id = create_queued_scan(auth_client, target_id)
    endpoint = f"/api/v1/scans/{scan_id}/cancel"

    first = auth_client.post(endpoint)
    second = auth_client.post(endpoint)

    assert first.status_code == 200
    assert second.status_code == 200

    assert first.json()["status"] == "cancelled"
    assert second.json()["status"] == "cancelled"

    assert (
        first.json()["cancel_requested_at"]
        == second.json()["cancel_requested_at"]
    )


def test_compare_scans_returns_new_fixed_and_still_open(auth_client, target_id):
    from tests.test_scan_lifecycle import create_queued_scan, get_test_db
    from app.models.finding import Finding

    baseline_id = create_queued_scan(auth_client, target_id)
    current_id = create_queued_scan(auth_client, target_id)

    db_generator, db = get_test_db(auth_client)
    try:
        db.add_all(
            [
                Finding(
                    scan_id=baseline_id,
                    scanner_name="A11",
                    title="Missing HSTS header",
                    severity="low",
                    description="HSTS missing",
                    evidence={},
                    remediation="Add HSTS",
                ),
                Finding(
                    scan_id=baseline_id,
                    scanner_name="A14",
                    title="Verbose Server header",
                    severity="info",
                    description="Server banner",
                    evidence={},
                    remediation="Hide banner",
                ),
                Finding(
                    scan_id=current_id,
                    scanner_name="A14",
                    title="Verbose Server header",
                    severity="info",
                    description="Server banner",
                    evidence={},
                    remediation="Hide banner",
                ),
                Finding(
                    scan_id=current_id,
                    scanner_name="A17",
                    title="Reflected XSS in q",
                    severity="high",
                    description="Reflected XSS",
                    evidence={},
                    remediation="Encode output",
                ),
            ]
        )
        db.commit()
    finally:
        db_generator.close()

    res = auth_client.get(
        f"/api/v1/scans/{current_id}/compare",
        params={"baseline_scan_id": baseline_id},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["new_count"] == 1
    assert body["fixed_count"] == 1
    assert body["still_open_count"] == 1
    changes = {item["title"]: item["change"] for item in body["items"]}
    assert changes["Reflected XSS in q"] == "new"
    assert changes["Missing HSTS header"] == "fixed"
    assert changes["Verbose Server header"] == "still_open"


def test_get_scan_coverage_returns_matrix_and_counts(auth_client, target_id):
    from tests.test_scan_lifecycle import create_queued_scan, get_test_db
    from app.models.agent_execution import AgentExecution
    from app.models.finding import Finding

    scan_id = create_queued_scan(auth_client, target_id)

    db_generator, db = get_test_db(auth_client)
    try:
        db.add_all(
            [
                AgentExecution(
                    scan_id=scan_id,
                    agent_id="A01",
                    agent_name="Subdomain Discovery",
                    attempt_number=1,
                    status="completed",
                    findings_count=0,
                    assets_discovered=1,
                ),
                AgentExecution(
                    scan_id=scan_id,
                    agent_id="A11",
                    agent_name="Security Headers",
                    attempt_number=1,
                    status="completed",
                    findings_count=1,
                    assets_discovered=0,
                ),
                AgentExecution(
                    scan_id=scan_id,
                    agent_id="A12",
                    agent_name="TLS Configuration",
                    attempt_number=1,
                    status="failed",
                    findings_count=0,
                    assets_discovered=0,
                    error_message="TLS handshake timeout",
                ),
                Finding(
                    scan_id=scan_id,
                    scanner_name="A11",
                    title="Missing CSP",
                    severity="medium",
                    description="CSP missing",
                    evidence={},
                    remediation="Add CSP",
                ),
            ]
        )
        db.commit()
    finally:
        db_generator.close()

    res = auth_client.get(f"/api/v1/scans/{scan_id}/coverage")
    assert res.status_code == 200
    body = res.json()
    assert body["scan_id"] == scan_id
    assert body["failed_count"] >= 1
    assert body["skipped_count"] >= 1
    assert len(body["hosts"]) >= 1
    assert len(body["agents"]) >= 16
    cells = {(c["agent_id"], c["host"]): c for c in body["cells"]}
    host = body["hosts"][0]
    assert cells[("A01", host)]["status"] == "tested"
    assert cells[("A11", host)]["status"] == "findings"
    assert cells[("A12", host)]["status"] == "failed"
    assert cells[("A12", host)]["error_message"] == "TLS handshake timeout"


def test_full_scan_forwards_and_cleans_up_ephemeral_auth_headers(auth_client, target_id):
    from unittest.mock import patch
    from tests.test_full_scan_orchestration import create_approved_authorization
    from tests.test_scan_lifecycle import get_test_db
    from app.scanners.orchestrator import OrchestrationResult
    from app.services.scan_service import _scan_auth_path, process_next_scan

    auth_req_id = create_approved_authorization(auth_client, target_id)

    res = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "authorization_request_id": auth_req_id,
            "scan_type": "full",
            "auth_headers": {"Authorization": "Bearer userA"},
            "secondary_auth_headers": {"Authorization": "Bearer userB"},
        },
    )
    assert res.status_code == 201
    scan_id = res.json()["id"]
    assert _scan_auth_path(scan_id).is_file()

    captured_meta = {}

    def fake_run(self, context, **kwargs):
        captured_meta.update(context.metadata)
        return OrchestrationResult(results={}, findings=(), discovered_assets=())

    db_generator, db = get_test_db(auth_client)
    try:
        with patch("app.services.scan_service.AgentOrchestrator.run", new=fake_run):
            processed = process_next_scan(db)
        assert processed is not None
        assert processed.status == "completed"
    finally:
        db_generator.close()

    assert captured_meta["auth_headers"] == {"Authorization": "Bearer userA"}
    assert captured_meta["secondary_auth_headers"] == {"Authorization": "Bearer userB"}
    assert not _scan_auth_path(scan_id).exists()


def test_create_scan_defaults_scan_type_to_full(auth_client, target_id):
    from tests.test_scan_lifecycle import create_approved_authorization

    authorization_request_id = create_approved_authorization(auth_client, target_id)

    response = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "authorization_request_id": authorization_request_id,
        },
    )
    assert response.status_code == 201
    assert response.json()["scan_type"] == "full"


def test_full_scan_performs_form_login_and_injects_session_cookie(auth_client, target_id, monkeypatch):
    from urllib.parse import parse_qs
    from unittest.mock import patch
    import httpx
    from tests.test_full_scan_orchestration import create_approved_authorization
    from tests.test_scan_lifecycle import get_test_db
    from app.scanners.orchestrator import OrchestrationResult
    from app.services.scan_service import _scan_auth_path, process_next_scan

    auth_req_id = create_approved_authorization(auth_client, target_id)
    login_requests: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/login" and req.method == "GET":
            login_requests.append(("GET", ""))
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/html",
                    "set-cookie": "pre_sess=boot; Path=/",
                },
                text=(
                    '<form action="/login" method="POST">'
                    '<input type="hidden" name="csrf_token" value="tok-123"/>'
                    '<input type="text" name="username"/>'
                    '<input type="password" name="password"/>'
                    "</form>"
                ),
            )
        if req.url.path == "/login" and req.method == "POST":
            body = req.content.decode("utf-8")
            login_requests.append(("POST", body))
            parsed = parse_qs(body)
            assert parsed["csrf_token"] == ["tok-123"]
            assert parsed["username"] == ["alice"]
            assert parsed["password"] == ["s3cr3t"]
            return httpx.Response(
                302,
                headers={
                    "location": "/dashboard",
                    "set-cookie": "session=auth-xyz; Path=/; HttpOnly",
                },
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kwargs: real_client(transport=transport, follow_redirects=kwargs.get("follow_redirects", False)),
    )

    res = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "authorization_request_id": auth_req_id,
            "login_config": {
                "login_url": "https://scan-test.example.com/login",
                "username": "alice",
                "password": "s3cr3t",
            },
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["scan_type"] == "full"
    scan_id = data["id"]
    assert _scan_auth_path(scan_id).is_file()

    captured_meta = {}

    def fake_run(self, context, **kwargs):
        captured_meta.update(context.metadata)
        return OrchestrationResult(results={}, findings=(), discovered_assets=())

    db_generator, db = get_test_db(auth_client)
    try:
        with patch("app.services.scan_service.AgentOrchestrator.run", new=fake_run):
            processed = process_next_scan(db)
        assert processed is not None
        assert processed.status == "completed"
    finally:
        db_generator.close()

    assert len(login_requests) == 2
    cookie_header = captured_meta["auth_headers"]["Cookie"]
    assert "session=auth-xyz" in cookie_header
    assert not _scan_auth_path(scan_id).exists()


def test_perform_form_login_rejects_out_of_scope_login_url():
    from app.services.scan_service import _perform_form_login

    called = False

    def fail_factory(_timeout: float):
        nonlocal called
        called = True
        raise AssertionError("Should not open HTTP client for out-of-scope login_url")

    cookie = _perform_form_login(
        {
            "login_url": "https://evil.example.net/login",
            "username": "alice",
            "password": "secret",
        },
        authorized_value="example.com",
        target_type="domain",
        timeout_seconds=5.0,
        client_factory=fail_factory,
    )
    assert cookie is None
    assert called is False


