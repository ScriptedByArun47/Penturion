"""Unit tests for A04 Port Scanning (Naabu, Nmap XML, and Python fallback)."""

import json
from datetime import datetime, timezone
from threading import Event
from types import SimpleNamespace

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.recon import port_scanning
from app.scanners.recon.port_scanning import PortScanningAgent


class FakeLimiter:
    def acquire(self, host, timeout=None):
        return True

    def release(self, host):
        pass


def make_context():
    asset = DiscoveredAsset(
        value="app.example.com",
        asset_type="subdomain",
        source_agent="A01",
        discovered_at=datetime.now(timezone.utc),
        scope_status="in_scope",
    )
    return AgentExecutionContext(
        scan_id="scan-port-test",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=(asset,),
    )


def test_a04_parses_naabu_json(monkeypatch):
    monkeypatch.setattr(
        port_scanning,
        "resolve_public_destination",
        lambda host: SimpleNamespace(addresses=["93.184.216.34"]),
    )
    naabu_lines = [
        json.dumps({"ip": "93.184.216.34", "port": 80, "protocol": "tcp"}),
        json.dumps({"ip": "93.184.216.34", "port": 443, "protocol": "tcp"}),
    ]
    agent = PortScanningAgent(
        enable_external_tool=True,
        naabu_runner=lambda ip, timeout: naabu_lines,
        nmap_runner=lambda ip, timeout: None,
    )
    result = agent.execute(make_context())

    assert result.success is True
    assert {c.value for c in result.asset_candidates} == {
        "app.example.com:80",
        "app.example.com:443",
    }
    assert all(c.metadata["source"] == "naabu" for c in result.asset_candidates)


def test_a04_parses_nmap_xml_and_emits_service_banner(monkeypatch):
    monkeypatch.setattr(
        port_scanning,
        "resolve_public_destination",
        lambda host: SimpleNamespace(addresses=["93.184.216.34"]),
    )
    xml_out = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open" />
            <service name="http" product="nginx" version="1.18.0" />
          </port>
        </ports>
      </host>
    </nmaprun>"""
    agent = PortScanningAgent(
        enable_external_tool=True,
        naabu_runner=lambda ip, timeout: None,
        nmap_runner=lambda ip, timeout: xml_out,
    )
    result = agent.execute(make_context())

    assert result.success is True
    by_type = {c.asset_type: c for c in result.asset_candidates}
    assert by_type["open_port"].value == "app.example.com:80"
    assert by_type["service"].value == "nginx/1.18.0"


def test_a04_falls_back_to_python_prober(monkeypatch):
    monkeypatch.setattr(
        port_scanning,
        "resolve_public_destination",
        lambda host: SimpleNamespace(addresses=["93.184.216.34"]),
    )

    class FakeProber:
        def is_open(self, ip, port, timeout):
            return port == 443

    agent = PortScanningAgent(
        prober=FakeProber(),
        ports=((80, "http"), (443, "https")),
    )
    result = agent.execute(make_context())

    assert result.success is True
    assert len(result.asset_candidates) == 1
    assert result.asset_candidates[0].value == "app.example.com:443"
    assert result.asset_candidates[0].metadata["service"] == "https"


def test_a04_python_banner_grabber_emits_service_asset(monkeypatch):
    monkeypatch.setattr(
        port_scanning,
        "resolve_public_destination",
        lambda host: SimpleNamespace(addresses=["93.184.216.34"]),
    )

    class BannerProber:
        def is_open(self, ip, port, timeout):
            return port == 22

        def grab_banner(self, ip, port, timeout):
            return "SSH-2.0-OpenSSH_8.9p1" if port == 22 else None

    agent = PortScanningAgent(
        prober=BannerProber(),
        ports=((22, "ssh"), (80, "http")),
    )
    result = agent.execute(make_context())

    assert result.success is True
    by_type = {c.asset_type: c for c in result.asset_candidates}
    assert by_type["open_port"].value == "app.example.com:22"
    assert by_type["service"].value == "SSH-2.0-OpenSSH_8.9p1"
    assert by_type["service"].metadata["source"] == "python_banner"
