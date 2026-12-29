"""OpenAPI/Swagger and GraphQL introspection discovery helpers for A08 -> A17."""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.base import ScanFinding
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope


OPENAPI_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
)

GRAPHQL_PATHS: tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
)

_HTML_RE = re.compile(r"^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)", re.IGNORECASE)
_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")
_GRAPHQL_INTROSPECTION_QUERY = {
    "query": "{__schema{queryType{name} types{name}}}"
}


def _looks_like_html(text: str) -> bool:
    return bool(_HTML_RE.search(text[:512]))


def _matches_soft404(
    response: httpx.Response,
    soft404: tuple[str, int, str] | None,
) -> bool:
    if soft404 is None or not response.content:
        return False
    base_hash, base_len, base_ctype = soft404
    probe_ctype = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    probe_hash = hashlib.sha256(response.content).hexdigest()
    return probe_hash == base_hash or (
        probe_ctype == base_ctype and abs(len(response.content) - base_len) <= 16
    )


def _extract_body_fields(operation: dict[str, Any]) -> list[str]:
    fields: list[str] = []
    # OpenAPI 3.x requestBody
    req_body = operation.get("requestBody")
    if isinstance(req_body, dict):
        content = req_body.get("content")
        if isinstance(content, dict):
            for media in content.values():
                if not isinstance(media, dict):
                    continue
                schema = media.get("schema")
                if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                    for key in schema["properties"]:
                        if isinstance(key, str) and key not in fields:
                            fields.append(key)

    # Swagger 2.0 in="body" or in="formData"
    params = operation.get("parameters")
    if isinstance(params, list):
        for p in params:
            if not isinstance(p, dict):
                continue
            loc = p.get("in")
            if loc == "formData" and isinstance(p.get("name"), str):
                if p["name"] not in fields:
                    fields.append(p["name"])
            elif loc == "body" and isinstance(p.get("schema"), dict):
                props = p["schema"].get("properties")
                if isinstance(props, dict):
                    for key in props:
                        if isinstance(key, str) and key not in fields:
                            fields.append(key)
    return fields[:10]


def parse_openapi_spec(
    spec_url: str,
    data: dict[str, Any],
    context: AgentExecutionContext,
    max_endpoints: int = 40,
) -> tuple[str, list[str], list[AssetCandidate]]:
    """Parse OpenAPI/Swagger JSON into summary metadata and in-scope AssetCandidates."""
    spec_version = str(data.get("openapi") or data.get("swagger") or "unknown")
    raw_paths = data.get("paths")
    if not isinstance(raw_paths, dict):
        return spec_version, [], []

    parsed_spec = urlsplit(spec_url)
    base_origin = f"{parsed_spec.scheme}://{parsed_spec.netloc}/"
    base_path = str(data.get("basePath") or "").strip("/")
    if base_path:
        base_origin = urljoin(base_origin, f"{base_path}/")

    sample_paths: list[str] = []
    candidates: list[AssetCandidate] = []
    seen_candidates: set[tuple[str, str]] = set()

    for raw_path, path_item in raw_paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        if len(sample_paths) < 10:
            sample_paths.append(raw_path)

        path_level_params = (
            path_item.get("parameters")
            if isinstance(path_item.get("parameters"), list)
            else []
        )
        concrete_path = _PATH_PARAM_RE.sub("1", raw_path).lstrip("/")
        endpoint_base = urljoin(base_origin, concrete_path)

        for method_key in ("get", "post", "put", "patch", "delete"):
            if len(candidates) >= max_endpoints:
                break
            op = path_item.get(method_key)
            if not isinstance(op, dict):
                continue

            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            query_names: list[str] = []
            for p in [*path_level_params, *op_params]:
                if isinstance(p, dict) and p.get("in") == "query" and isinstance(p.get("name"), str):
                    if p["name"] not in query_names:
                        query_names.append(p["name"])

            body_fields = _extract_body_fields(op) if method_key in {"post", "put", "patch"} else []
            full_url = endpoint_base
            if method_key == "get" and query_names:
                qs = urlencode([(k, "test") for k in query_names[:5]])
                full_url = f"{endpoint_base}?{qs}"

            try:
                validate_target_in_scope(
                    full_url,
                    context.authorized_value,
                    context.target_type,
                )
            except ScopeValidationError:
                continue

            dedup_key = (method_key.upper(), full_url)
            if dedup_key in seen_candidates:
                continue
            seen_candidates.add(dedup_key)

            metadata: dict[str, Any] = {
                "method": method_key.upper(),
                "discovered_from": spec_url,
                "openapi_path": raw_path,
            }
            if query_names:
                metadata["query_params"] = query_names[:10]
            if body_fields:
                metadata["form_params"] = body_fields

            candidates.append(
                AssetCandidate(
                    value=full_url,
                    asset_type="endpoint",
                    metadata=metadata,
                )
            )

    return spec_version, sample_paths, candidates


def discover_api_surfaces(
    client: httpx.Client,
    base_urls: list[str],
    soft404_by_base: dict[str, tuple[str, int, str] | None],
    context: AgentExecutionContext,
    deadline: float,
    per_request_timeout: float,
) -> tuple[list[ScanFinding], list[AssetCandidate]]:
    """Probe OpenAPI/Swagger specs and GraphQL introspection endpoints."""
    findings: list[ScanFinding] = []
    candidates: list[AssetCandidate] = []
    seen_urls: set[str] = set()

    for base_url in base_urls:
        hostname = urlsplit(base_url).hostname or ""
        soft404 = soft404_by_base.get(base_url)

        # 1. OpenAPI / Swagger specifications
        for path in OPENAPI_PATHS:
            if context.cancel_event.is_set():
                raise AgentExecutionCancelled("API discovery was cancelled.")
            if time.monotonic() >= deadline:
                return findings, candidates

            probe_url = urljoin(base_url, path)
            if probe_url in seen_urls:
                continue
            try:
                validate_target_in_scope(
                    probe_url,
                    context.authorized_value,
                    context.target_type,
                )
            except ScopeValidationError:
                continue

            if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                continue

            try:
                resp = client.get(probe_url)
                if resp.status_code != 200 or not resp.content:
                    continue
                if _matches_soft404(resp, soft404):
                    continue
                text = resp.text or ""
                if "text/html" in resp.headers.get("content-type", "").lower() or _looks_like_html(text):
                    continue
                try:
                    data = json.loads(text)
                except ValueError:
                    continue
                if not isinstance(data, dict):
                    continue
                if ("openapi" not in data and "swagger" not in data) or not isinstance(data.get("paths"), dict):
                    continue

                seen_urls.add(probe_url)
                spec_version, sample_paths, spec_candidates = parse_openapi_spec(
                    probe_url, data, context
                )
                candidates.extend(spec_candidates)
                findings.append(
                    ScanFinding(
                        title=f"Exposed OpenAPI / Swagger specification ({path})",
                        severity="low",
                        description=(
                            f"An OpenAPI/Swagger specification (v{spec_version}) is publicly accessible at "
                            f"{path}, exposing {len(data['paths'])} API path(s)."
                        ),
                        evidence={
                            "url": probe_url,
                            "http_status": resp.status_code,
                            "spec_version": spec_version,
                            "paths_count": len(data["paths"]),
                            "sample_paths": sample_paths,
                            "discovered_endpoints": len(spec_candidates),
                            "confidence": "high",
                        },
                        remediation=(
                            "Restrict access to API documentation endpoints (/openapi.json, /swagger.json, "
                            "/v3/api-docs) in production unless intentionally public."
                        ),
                    )
                )
            except httpx.HTTPError:
                continue
            finally:
                context.request_limiter.release(hostname)

        # 2. GraphQL introspection
        for path in GRAPHQL_PATHS:
            if context.cancel_event.is_set():
                raise AgentExecutionCancelled("API discovery was cancelled.")
            if time.monotonic() >= deadline:
                return findings, candidates

            probe_url = urljoin(base_url, path)
            if probe_url in seen_urls:
                continue
            try:
                validate_target_in_scope(
                    probe_url,
                    context.authorized_value,
                    context.target_type,
                )
            except ScopeValidationError:
                continue

            if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                continue

            try:
                resp = client.post(
                    probe_url,
                    json=_GRAPHQL_INTROSPECTION_QUERY,
                    headers={"Accept": "application/json"},
                )
                if resp.status_code != 200 or not resp.content:
                    continue
                if _matches_soft404(resp, soft404):
                    continue
                text = resp.text or ""
                if "text/html" in resp.headers.get("content-type", "").lower() or _looks_like_html(text):
                    continue
                try:
                    payload = json.loads(text)
                except ValueError:
                    continue
                if not isinstance(payload, dict):
                    continue
                data_obj = payload.get("data")
                if not isinstance(data_obj, dict):
                    continue
                schema_obj = data_obj.get("__schema")
                if not isinstance(schema_obj, dict):
                    continue

                seen_urls.add(probe_url)
                query_type = (
                    schema_obj.get("queryType", {}).get("name")
                    if isinstance(schema_obj.get("queryType"), dict)
                    else None
                )
                types_list = schema_obj.get("types")
                type_count = len(types_list) if isinstance(types_list, list) else 0

                candidates.append(
                    AssetCandidate(
                        value=probe_url,
                        asset_type="endpoint",
                        metadata={
                            "method": "POST",
                            "protocol": "graphql",
                            "discovered_from": probe_url,
                        },
                    )
                )
                findings.append(
                    ScanFinding(
                        title=f"GraphQL introspection enabled ({path})",
                        severity="medium",
                        description=(
                            f"The GraphQL endpoint at {path} allows unauthenticated schema introspection, "
                            f"disclosing {type_count} schema type(s)."
                        ),
                        evidence={
                            "url": probe_url,
                            "http_status": resp.status_code,
                            "query_type": query_type,
                            "type_count": type_count,
                            "confidence": "high",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        },
                        remediation=(
                            "Disable GraphQL introspection in production environments and enforce "
                            "authentication/authorization on schema queries."
                        ),
                    )
                )
            except httpx.HTTPError:
                continue
            finally:
                context.request_limiter.release(hostname)

    return findings, candidates
