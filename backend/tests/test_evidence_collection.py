"""Tests for Module 24: Evidence storage and /findings/{id}/evidence endpoint."""

import pytest

from app.evidence.store import (
    list_scan_evidence,
    load_finding_evidence,
    save_finding_evidence,
)
from tests.test_findings_and_reports import _seed_scan_and_finding


def test_evidence_store_roundtrip_and_path_traversal_guard(tmp_path):
    path = save_finding_evidence(
        scan_id="scan-001",
        finding_id="fnd-001",
        payload={"finding_id": "fnd-001", "evidence": {"http_status": 200}},
        base_dir=tmp_path,
    )
    assert path.is_file()

    loaded = load_finding_evidence(
        scan_id="scan-001",
        finding_id="fnd-001",
        base_dir=tmp_path,
    )
    assert loaded is not None
    assert loaded["evidence"]["http_status"] == 200

    assert list_scan_evidence(scan_id="scan-001", base_dir=tmp_path) == ["fnd-001"]

    with pytest.raises(ValueError):
        save_finding_evidence(
            scan_id="../escape",
            finding_id="fnd-001",
            payload={},
            base_dir=tmp_path,
        )


def test_get_finding_evidence_endpoint(client, auth_client, target_id):
    scan_id, finding_id = _seed_scan_and_finding(auth_client, target_id)

    res = auth_client.get(f"/api/v1/findings/{finding_id}/evidence")
    assert res.status_code == 200
    body = res.json()
    assert body["finding_id"] == finding_id
    assert body["scan_id"] == scan_id
    assert body["evidence"]["missing_header"] == "content-security-policy"

    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "other-evidence@example.com", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "other-evidence@example.com", "password": "StrongPassword123!"},
    )
    token = login.json()["access_token"]
    denied = client.get(
        f"/api/v1/findings/{finding_id}/evidence",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert denied.status_code == 404
