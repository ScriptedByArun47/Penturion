"""Unit tests for expanded A06 fingerprinting and A12 weak cipher detection."""

from datetime import datetime, timedelta, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.cve_detection import CVEDetectionAgent
from app.scanners.checks.technology_fingerprinting import TechnologyFingerprintingAgent
from app.scanners.checks.tls_configuration import TLSConfigurationAgent, TLSProbeInfo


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
        scan_id="scan-tech-tls",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a06_detects_jquery_version_and_feeds_a13():
    html = '<script src="/assets/jquery-3.4.1.min.js"></script><div ng-version="16.2.0"></div>'
    headers = {"x-vercel-id": "iad1::abc"}
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            headers=[("x-vercel-id", headers["x-vercel-id"]), ("set-cookie", "JSESSIONID=abc; Path=/")],
            text=html,
        )
    )
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    a06_res = TechnologyFingerprintingAgent(client_factory=factory).execute(make_context())
    assert a06_res.success is True
    values = {c.value for c in a06_res.asset_candidates}
    assert {"Vercel", "Java / Servlet", "Angular", "jQuery/3.4.1"}.issubset(values)

    discovered = tuple(
        DiscoveredAsset(
            value=c.value,
            asset_type=c.asset_type,
            source_agent="A06",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata=dict(c.metadata),
        )
        for c in a06_res.asset_candidates
    )
    a13_res = CVEDetectionAgent(enable_external_tool=False).execute(make_context(extra_assets=discovered))
    assert a13_res.success is True
    assert any("CVE-2020-11022" in f.title for f in a13_res.findings)


def test_a12_flags_weak_tls_cipher_suite():
    class WeakCipherInspector:
        def inspect(self, hostname: str, port: int, timeout: float) -> TLSProbeInfo:
            return TLSProbeInfo(
                protocol_version="TLSv1.2",
                cipher_name="ECDHE-RSA-DES-CBC3-SHA",
                not_after=datetime.now(timezone.utc) + timedelta(days=90),
            )

    result = TLSConfigurationAgent(inspector=WeakCipherInspector()).execute(make_context())
    assert result.success is True
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.title == "Weak TLS cipher suite negotiated"
    assert f.severity == "medium"
    assert "DES-CBC" in f.evidence["weak_indicators"]


def test_a06_parses_whatweb_json_and_bootstrap_express():
    import json
    from app.scanners.checks.technology_fingerprinting import parse_whatweb_json

    ww_json = json.dumps(
        [
            {
                "target": "https://app.example.com/",
                "plugins": {
                    "Nginx": {"version": ["1.24.0"]},
                    "Title": {"string": ["Home"]},
                },
            }
        ]
    )
    assert parse_whatweb_json(ww_json) == [("Nginx/1.24.0", "https://app.example.com/")]

    html = '<link href="/bootstrap-5.3.2.min.css" /><script>SwaggerUIBundle()</script>'
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            headers=[("set-cookie", "connect.sid=xyz; Path=/"), ("x-nextjs-cache", "HIT")],
            text=html,
        )
    )
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)
    res = TechnologyFingerprintingAgent(client_factory=factory).execute(make_context())
    assert res.success is True
    vals = {c.value for c in res.asset_candidates}
    assert {"Express / Node.js", "Next.js", "Bootstrap/5.3.2", "Swagger UI"}.issubset(vals)


def test_a12_parses_testssl_json_enumerating_protocols_and_ciphers():
    import json

    ts_payload = json.dumps(
        [
            {"id": "TLS1", "severity": "MEDIUM", "finding": "TLS 1.0 offered"},
            {"id": "RC4", "severity": "HIGH", "finding": "RC4 cipher suites offered", "cve": "CVE-2013-2566"},
            {"id": "TLS1_3", "severity": "OK", "finding": "offered"},
        ]
    )
    agent = TLSConfigurationAgent(
        enable_external_tool=True,
        testssl_runner=lambda host, port, timeout: ts_payload,
    )
    result = agent.execute(make_context())
    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert set(titles.keys()) == {"TLS configuration issue: TLS1", "TLS configuration issue: RC4"}
    assert titles["TLS configuration issue: RC4"].severity == "high"
    assert titles["TLS configuration issue: RC4"].evidence["source"] == "testssl.sh"
