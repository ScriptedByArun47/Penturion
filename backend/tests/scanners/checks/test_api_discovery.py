"""Unit tests for OpenAPI/Swagger and GraphQL introspection discovery in A08 -> A17."""

from datetime import datetime, timezone
from threading import Event

import httpx

from app.scanners.agent_context import AgentExecutionContext, DiscoveredAsset
from app.scanners.checks.sensitive_file_discovery import SensitiveFileDiscoveryAgent
from app.scanners.checks.xss_detection import XSSDetectionAgent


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
        scan_id="scan-api-discovery",
        target="example.com",
        target_type="domain",
        authorized_value="example.com",
        timeout_seconds=30,
        cancel_event=Event(),
        request_limiter=FakeLimiter(),
        discovered_assets=assets,
    )


def test_a08_discovers_openapi_spec_and_graphql_introspection():
    openapi_doc = {
        "openapi": "3.0.1",
        "paths": {
            "/api/search": {
                "get": {
                    "parameters": [{"name": "q", "in": "query"}],
                }
            },
            "/api/users": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "properties": {
                                        "username": {"type": "string"},
                                        "role": {"type": "string"},
                                    }
                                }
                            }
                        }
                    }
                }
            },
        },
    }

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/openapi.json" and req.method == "GET":
            return httpx.Response(200, json=openapi_doc)
        if req.url.path == "/graphql" and req.method == "POST":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "types": [{"name": "Query"}, {"name": "User"}],
                        }
                    }
                },
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = SensitiveFileDiscoveryAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    titles = {f.title: f for f in result.findings}
    assert "Exposed OpenAPI / Swagger specification (/openapi.json)" in titles
    assert "GraphQL introspection enabled (/graphql)" in titles

    spec_finding = titles["Exposed OpenAPI / Swagger specification (/openapi.json)"]
    assert spec_finding.severity == "low"
    assert spec_finding.evidence["spec_version"] == "3.0.1"
    assert spec_finding.evidence["paths_count"] == 2

    gql_finding = titles["GraphQL introspection enabled (/graphql)"]
    assert gql_finding.severity == "medium"
    assert gql_finding.evidence["query_type"] == "Query"
    assert gql_finding.evidence["type_count"] == 2

    endpoints = {c.value: c for c in result.asset_candidates}
    assert "https://app.example.com/api/search?q=test" in endpoints
    assert "https://app.example.com/api/users" in endpoints
    assert endpoints["https://app.example.com/api/users"].metadata["form_params"] == [
        "username",
        "role",
    ]
    assert "https://app.example.com/graphql" in endpoints


def test_a08_ignores_html_soft404_for_openapi_and_graphql():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<!doctype html><html><body>SPA Shell</body></html>",
        )

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    result = SensitiveFileDiscoveryAgent(client_factory=factory).execute(make_context())

    assert result.success is True
    assert result.findings == ()
    assert result.asset_candidates == ()


def test_a08_openapi_endpoints_feed_a17_parameter_analysis():
    openapi_doc = {
        "swagger": "2.0",
        "paths": {
            "/api/items": {
                "get": {
                    "parameters": [{"name": "filter", "in": "query"}],
                }
            }
        },
    }

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/swagger.json":
            return httpx.Response(200, json=openapi_doc)
        if req.url.path == "/api/items":
            val = req.url.params.get("filter", "")
            if "penturionxss94" in val:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/html"},
                    text=f"<p>{val}</p>",
                )
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>ok</p>")
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    factory = lambda timeout: httpx.Client(transport=transport, timeout=timeout)

    a08_res = SensitiveFileDiscoveryAgent(client_factory=factory).execute(make_context())
    assert a08_res.success is True

    discovered = tuple(
        DiscoveredAsset(
            value=c.value,
            asset_type=c.asset_type,
            source_agent="A08",
            discovered_at=datetime.now(timezone.utc),
            scope_status="in_scope",
            metadata=dict(c.metadata),
        )
        for c in a08_res.asset_candidates
    )

    a19_res = XSSDetectionAgent(
        client_factory=factory,
        enable_browser_validation=False,
        enable_external_tool=False,
    ).execute(make_context(extra_assets=discovered))

    assert a19_res.success is True
    assert any(
        "xss" in f.title.lower() and "filter" in f.title.lower()
        for f in a19_res.findings
    )
