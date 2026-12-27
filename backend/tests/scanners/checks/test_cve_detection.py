"""Unit tests for A13 CVE Detection (Nuclei JSONL parser + Python fallback)."""

import json
from datetime import datetime, timezone
from threading import Event

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cve_detection import CVEDetectionAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context(extra_assets=()):
    assets = (
        DiscoveredAsset(
            value="https://app.example.com/",
            asset_type="live_host",
            source_agent="A03",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
        ),
        *extra_assets,
    )
    return AgentExecutionContext(
        scan_id="scan-cve-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a13_parses_nuclei_jsonl_and_filters_out_of_scope():
    in_scope_hit = json.dumps(
        {
            "template-id": "CVE-2021-41773",
            "matched-at": "https://app.example.com/cgi-bin/.%2e/.%2e/etc/passwd",
            "matcher-name": "passwd",
            "extracted-results": ["root:x:0:0:"],
            "info": {
                "name": "Apache 2.4.49 Path Traversal",
                "severity": "critical",
                "description": "Verified path traversal.",
                "remediation": "Upgrade Apache to 2.4.51+.",
                "classification": {
                    "cve-id": "CVE-2021-41773",
                    "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                },
            },
        }
    )
    out_of_scope_hit = json.dumps(
        {
            "template-id": "CVE-2021-41773",
            "matched-at": "https://evil.other.com/",
            "info": {"name": "Out of scope", "severity": "critical"},
        }
    )

    agent = CVEDetectionAgent(
        enable_external_tool=True,
        nuclei_runner=lambda urls, timeout: [in_scope_hit, out_of_scope_hit],
    )
    result = agent.execute(make_context())

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.severity == "critical"
    assert f.evidence["source"] == "nuclei"
    assert f.evidence["confidence"] == "high"
    assert f.evidence["template_id"] == "CVE-2021-41773"


def test_a13_python_fallback_when_nuclei_unavailable():
    tech = DiscoveredAsset(
        value="Apache/2.4.49",
        asset_type="technology",
        source_agent="A06",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
        metadata={"url": "https://app.example.com/"},
    )
    agent = CVEDetectionAgent(
        enable_external_tool=True,
        nuclei_runner=lambda urls, timeout: None,
    )
    result = agent.execute(make_context(extra_assets=(tech,)))

    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert "CVE-2021-41773" in f.title
    assert f.evidence["source"] in {"python_catalog", "python_rules"}
    assert f.evidence["confidence"] == "medium"


def test_a13_matches_version_range_catalog_and_custom_json_feed(tmp_path):
    custom_feed = tmp_path / "custom_cves.json"
    custom_feed.write_text(
        json.dumps(
            [
                {
                    "cve_id": "CVE-2024-99999",
                    "product": "caddy",
                    "min_version": "2.0.0",
                    "max_version_exclusive": "2.7.5",
                    "severity": "high",
                    "summary": "Custom feed vulnerability.",
                    "remediation": "Upgrade Caddy to 2.7.5+.",
                }
            ]
        ),
        encoding="utf-8",
    )
    assets = (
        DiscoveredAsset(
            value="OpenSSH_8.9p1",
            asset_type="service",
            source_agent="A04",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={"url": "app.example.com:22"},
        ),
        DiscoveredAsset(
            value="Caddy/2.6.4",
            asset_type="technology",
            source_agent="A06",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata={"url": "https://app.example.com/"},
        ),
    )
    agent = CVEDetectionAgent(
        enable_external_tool=False,
        catalog_path=custom_feed,
    )
    result = agent.execute(make_context(extra_assets=assets))

    assert result.success is True
    cves = {f.evidence["cve_id"] for f in result.findings}
    assert "CVE-2024-6387" in cves  # OpenSSH regreSSHion from built-in catalog
    assert "CVE-2024-99999" in cves  # Custom feed match
