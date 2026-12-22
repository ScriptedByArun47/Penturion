"""Tests for Module 27: Vulnerability analysis endpoint and analyzer."""

from tests.test_findings_and_reports import _seed_scan_and_finding


def test_analyze_finding_endpoint_for_owner_and_other_user(
    client,
    auth_client,
    target_id,
):
    _, finding_id = _seed_scan_and_finding(auth_client, target_id)

    res = auth_client.post(f"/api/v1/findings/{finding_id}/analyze")
    assert res.status_code == 200
    body = res.json()
    assert body["finding_id"] == finding_id
    assert body["priority"] == "P4 - Low"
    assert "Content-Security-Policy" in " ".join(body["remediation_steps"])
    assert body["verification_guidance"]

    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "other-analyze@example.com", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "other-analyze@example.com", "password": "StrongPassword123!"},
    )
    token = login.json()["access_token"]
    denied = client.post(
        f"/api/v1/findings/{finding_id}/analyze",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert denied.status_code == 404
