"""Tests for full orchestrated scan execution via scan_service."""

from unittest.mock import patch

from app.models.finding import Finding
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.orchestrator import OrchestrationResult
from app.services.scan_service import process_next_scan
from tests.test_scan_lifecycle import create_approved_authorization, get_test_db


def test_full_scan_executes_orchestrator_and_persists_findings(
    auth_client,
    target_id,
):
    auth_req_id = create_approved_authorization(auth_client, target_id)

    scan_res = auth_client.post(
        "/api/v1/scans",
        json={
            "target_id": target_id,
            "authorization_request_id": auth_req_id,
            "scan_type": "full",
        },
    )
    assert scan_res.status_code == 201
    scan_id = scan_res.json()["id"]
    assert scan_res.json()["scan_type"] == "full"

    mock_finding = ScanFinding(
        title="Missing Strict-Transport-Security header",
        severity="low",
        description="HSTS is not enabled.",
        evidence={"missing_header": "strict-transport-security"},
        remediation="Enable HSTS.",
    )
    mock_orch_result = OrchestrationResult(
        results={
            "A11": AgentResult(
                agent_id="A11",
                success=True,
                findings=(mock_finding,),
            )
        },
        findings=(mock_finding,),
        discovered_assets=(),
    )

    db_generator, db = get_test_db(auth_client)
    try:
        with patch(
            "app.services.scan_service.AgentOrchestrator.run",
            return_value=mock_orch_result,
        ):
            processed = process_next_scan(db)

        assert processed is not None
        assert processed.id == scan_id
        assert processed.status == "completed"

        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
        assert len(findings) == 1
        assert findings[0].scanner_name == "A11"
        assert findings[0].title == "Missing Strict-Transport-Security header"
    finally:
        db_generator.close()
