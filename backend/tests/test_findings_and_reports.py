"""Tests for /api/v1/findings and /api/v1/reports endpoints."""

from app.core.database import get_db
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from tests.test_scan_lifecycle import create_approved_authorization


def get_test_db(client):
    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    return generator, db


def _seed_scan_and_finding(client, target_id, owner_email="targets-reviewer@example.com"):
    generator, db = get_test_db(client)
    try:
        user = db.query(User).filter(User.email == owner_email).first()
        assert user is not None

        scan = Scan(
            target_id=target_id,
            requested_by=user.id,
            status="completed",
            scan_type="web",
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        finding = Finding(
            scan_id=scan.id,
            scanner_name="A11",
            title="Missing Content-Security-Policy header",
            severity="low",
            description="CSP header is not configured.",
            evidence={"url": "https://example.com/", "missing_header": "content-security-policy"},
            remediation="Configure a Content-Security-Policy header.",
        )
        info_finding = Finding(
            scan_id=scan.id,
            scanner_name="A14",
            title="Informational server header note",
            severity="informational",
            description="Advisory note only.",
            evidence={"url": "https://example.com/"},
            remediation="No action required.",
        )
        db.add_all([finding, info_finding])
        db.commit()
        db.refresh(finding)
        return scan.id, finding.id
    finally:
        generator.close()


def test_list_and_get_findings_for_owner(auth_client, target_id):
    scan_id, finding_id = _seed_scan_and_finding(auth_client, target_id)

    res = auth_client.get("/api/v1/findings")
    assert res.status_code == 200
    items = res.json()
    assert len(items) == 2
    low_items = [item for item in items if item["id"] == finding_id]
    assert len(low_items) == 1
    assert low_items[0]["scan_id"] == scan_id
    assert low_items[0]["severity"] == "low"

    filtered = auth_client.get(f"/api/v1/findings?scan_id={scan_id}&severity=LOW")
    assert filtered.status_code == 200
    assert len(filtered.json()) == 1

    single = auth_client.get(f"/api/v1/findings/{finding_id}")
    assert single.status_code == 200
    assert single.json()["title"] == "Missing Content-Security-Policy header"


def test_findings_not_found_for_other_user(client, auth_client, target_id):
    _, finding_id = _seed_scan_and_finding(auth_client, target_id)

    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "other-findings-user@example.com", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "other-findings-user@example.com", "password": "StrongPassword123!"},
    )
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    res = client.get("/api/v1/findings", headers=headers)
    assert res.status_code == 200
    assert res.json() == []

    missing = client.get(f"/api/v1/findings/{finding_id}", headers=headers)
    assert missing.status_code == 404


def test_list_and_download_reports(auth_client, target_id):
    scan_id, _ = _seed_scan_and_finding(auth_client, target_id)

    res = auth_client.get("/api/v1/reports")
    assert res.status_code == 200
    reports = res.json()
    assert len(reports) == 1
    assert reports[0]["scan_id"] == scan_id
    assert reports[0]["findings_count"] == 1
    assert reports[0]["severity_counts"]["low"] == 1

    dl_json = auth_client.get(f"/api/v1/reports/{scan_id}/download?format=json")
    assert dl_json.status_code == 200
    assert "attachment;" in dl_json.headers["content-disposition"]
    body = dl_json.json()
    assert body["scan_id"] == scan_id
    assert len(body["findings"]) == 1
    assert len(body["findings"][0]["steps_to_reproduce"]) >= 2
    assert "curl" in body["findings"][0]["poc_curl"]
    assert "GET / HTTP/1.1" in body["findings"][0]["http_request"]
    assert "content-security-policy" in body["findings"][0]["http_response"]

    dl_text = auth_client.get(f"/api/v1/reports/{scan_id}/download?format=text")
    assert dl_text.status_code == 200
    assert "PENTURION Security Assessment Report" in dl_text.text
    assert "Missing Content-Security-Policy header" in dl_text.text
    assert "Steps to Reproduce:" in dl_text.text
    assert "Proof of Concept:" in dl_text.text

    dl_pdf = auth_client.get(f"/api/v1/reports/{scan_id}/download?format=pdf")
    assert dl_pdf.status_code == 200
    assert dl_pdf.headers["content-type"] == "application/pdf"
    assert ".pdf" in dl_pdf.headers["content-disposition"]
    assert dl_pdf.content.startswith(b"%PDF-")
    assert len(dl_pdf.content) > 1500

    dl_pdf_exec = auth_client.get(
        f"/api/v1/reports/{scan_id}/download?format=pdf&audience=executive&include_evidence=false"
    )
    assert dl_pdf_exec.status_code == 200
    assert dl_pdf_exec.content.startswith(b"%PDF-")


def test_finding_triage_and_retest_queues_verification_scan(auth_client, target_id):
    _, finding_id = _seed_scan_and_finding(auth_client, target_id)
    create_approved_authorization(auth_client, target_id)

    patch_res = auth_client.patch(
        f"/api/v1/findings/{finding_id}",
        json={"status": "triaged", "in_report": True},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "triaged"
    assert patch_res.json()["in_report"] is True

    retest_res = auth_client.post(f"/api/v1/findings/{finding_id}/retest")
    assert retest_res.status_code == 200
    body = retest_res.json()
    assert body["finding"]["status"] == "retest"
    assert body["retest_scan_id"] is not None

    scans_res = auth_client.get("/api/v1/scans")
    assert scans_res.status_code == 200
    assert any(s["id"] == body["retest_scan_id"] for s in scans_res.json())

    # Only findings marked in_report=True should appear when only_in_report=true
    dl_in_report = auth_client.get(
        f"/api/v1/reports/{body['finding']['scan_id']}/download?format=json&only_in_report=true"
    )
    assert dl_in_report.status_code == 200
    assert len(dl_in_report.json()["findings"]) == 1
