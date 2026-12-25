"""Unit tests for A10 Secret Analysis (Gitleaks JSON parser + Python fallback)."""

import json
from datetime import datetime, timezone
from threading import Event

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.secret_analysis import SecretAnalysisAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(js_content: str):
    asset = DiscoveredAsset(
        value="https://app.example.com/bundle.js",
        asset_type="javascript_asset",
        source_agent="A09",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
        metadata={"content": js_content},
    )
    return AgentExecutionContext(
        scan_id="scan-secret-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(asset,),
    )


def test_a10_parses_gitleaks_json_and_masks_secret():
    fake_secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    gitleaks_payload = json.dumps(
        [
            {
                "RuleID": "github-pat",
                "Description": "GitHub Personal Access Token",
                "File": "asset_0.js",
                "StartLine": 4,
                "Secret": fake_secret,
            }
        ]
    )
    agent = SecretAnalysisAgent(
        enable_external_tool=True,
        gitleaks_runner=lambda _dir: gitleaks_payload,
    )
    result = agent.execute(make_context(f'const t = "{fake_secret}";'))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.evidence["source"] == "gitleaks"
    assert f.evidence["masked_match"] == "ghp_...7890"
    assert f.evidence["line_number"] == 4


def test_a10_falls_back_to_python_when_gitleaks_unavailable():
    fake_secret = "AKIAIOSFODNN7EXAMPLE"
    agent = SecretAnalysisAgent(
        enable_external_tool=True,
        gitleaks_runner=lambda _dir: None,
    )
    result = agent.execute(make_context(f'const key = "{fake_secret}";'))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.evidence["source"] == "python_rules"
    assert "AWS Access Key ID" in f.title


def test_a10_parses_trufflehog_verified_active_secret():
    fake_secret = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    th_line = json.dumps(
        {
            "DetectorName": "Github",
            "Verified": True,
            "Raw": fake_secret,
            "SourceMetadata": {
                "Data": {
                    "Filesystem": {"file": "/tmp/asset_0.js", "line": 12}
                }
            },
        }
    )
    agent = SecretAnalysisAgent(
        enable_external_tool=True,
        gitleaks_runner=lambda _dir: None,
        trufflehog_runner=lambda _dir: [th_line],
    )
    result = agent.execute(make_context(f'const t = "{fake_secret}";'))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.severity == "critical"
    assert f.evidence["source"] == "trufflehog"
    assert f.evidence["verified"] is True
    assert f.evidence["line_number"] == 12
