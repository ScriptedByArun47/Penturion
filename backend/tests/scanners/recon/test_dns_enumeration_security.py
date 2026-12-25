"""Unit tests for A02 DNSx parsing, dangling CNAME takeover, and SPF checks."""

import json
from datetime import datetime, timezone
from threading import Event
from unittest.mock import Mock

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.recon.dns_enumeration import DNSEnumerationAgent, parse_dnsx_jsonl
from app.scanners.recon.dns_provider import DNSRecordData


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context():
    asset = DiscoveredAsset(
        value="blog.example.com",
        asset_type="subdomain",
        source_agent="A01",
        discovered_at=datetime.now(timezone.utc),
        asset_id="asset-dns-1",
        scope_status="in_scope",
    )
    return AgentExecutionContext(
        scan_id="scan-dns-sec",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(asset,),
    )


def test_parse_dnsx_jsonl():
    line = json.dumps(
        {
            "host": "blog.example.com",
            "ttl": 300,
            "a": ["93.184.216.34"],
            "cname": ["example.github.io"],
        }
    )
    parsed = parse_dnsx_jsonl([line], "blog.example.com")
    assert len(parsed) == 2
    assert {(r.record_type, r.value) for r in parsed} == {
        ("A", "93.184.216.34"),
        ("CNAME", "example.github.io"),
    }


def test_a02_detects_dangling_cname_and_permissive_spf():
    provider = Mock()
    provider.collect.return_value = [
        DNSRecordData(
            record_name="blog.example.com",
            record_type="CNAME",
            value="unclaimed-app.herokuapp.com",
            ttl=300,
        ),
        DNSRecordData(
            record_name="blog.example.com",
            record_type="TXT",
            value="v=spf1 +all",
            ttl=300,
        ),
    ]
    agent = DNSEnumerationAgent(
        provider=provider,
        enable_external_tool=True,
        subzy_runner=lambda host, timeout: True,
    )
    result = agent.execute(make_context())

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Potential subdomain takeover via dangling CNAME (Heroku)" in titles
    takeover = titles["Potential subdomain takeover via dangling CNAME (Heroku)"]
    assert takeover.severity == "high"
    assert takeover.evidence["verified_by_subzy"] is True
    assert "Permissive SPF record (+all) allows arbitrary senders" in titles
