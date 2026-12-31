"""Deterministic Steps to Reproduce, PoC, and HTTP Request/Response builder for reports."""

from __future__ import annotations

import shlex
from typing import Any
from urllib.parse import urlsplit

from app.models.finding import Finding


def _target_parts(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    host = parsed.netloc or "target"
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return host, path


def _build_curl_from_evidence(evidence: dict[str, Any]) -> str | None:
    if isinstance(evidence.get("poc_curl"), str) and evidence["poc_curl"].strip():
        return evidence["poc_curl"].strip()
    if isinstance(evidence.get("curl_command"), str) and evidence["curl_command"].strip():
        return evidence["curl_command"].strip()

    url = str(evidence.get("url") or evidence.get("matched_at") or "").strip()
    if not url:
        return None

    method = str(evidence.get("method") or "GET").upper()
    parts = ["curl", "-i", "-sS"]
    if method != "GET":
        parts.extend(["-X", method])

    test_origin = evidence.get("test_origin")
    if isinstance(test_origin, str) and test_origin:
        parts.extend(["-H", f"Origin: {test_origin}"])
    elif evidence.get("header") == "X-Forwarded-Host" and evidence.get("canary"):
        parts.extend(["-H", f"X-Forwarded-Host: {evidence['canary']}"])

    if method in {"POST", "PUT", "PATCH"} and isinstance(evidence.get("parameter"), str):
        param = evidence["parameter"]
        payload = evidence.get("payload") or evidence.get("canary") or "test"
        parts.extend(["-d", f"{param}={payload}"])

    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)


def _synthesize_http_request(evidence: dict[str, Any]) -> str:
    if isinstance(evidence.get("http_request"), str) and evidence["http_request"].strip():
        return evidence["http_request"].strip()

    url = str(evidence.get("url") or evidence.get("matched_at") or "").strip()
    if not url:
        return "No raw HTTP request captured for this non-HTTP check."

    host, path = _target_parts(url)
    method = str(evidence.get("method") or "GET").upper()
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Accept: */*"]

    if isinstance(evidence.get("test_origin"), str) and evidence["test_origin"]:
        lines.append(f"Origin: {evidence['test_origin']}")
    if evidence.get("header") == "X-Forwarded-Host" and evidence.get("canary"):
        lines.append(f"X-Forwarded-Host: {evidence['canary']}")
    if evidence.get("primary_status") is not None:
        lines.append("Authorization: Bearer <redacted>")

    if method in {"POST", "PUT", "PATCH"} and isinstance(evidence.get("parameter"), str):
        param = evidence["parameter"]
        payload = evidence.get("payload") or evidence.get("canary") or "test"
        body = f"{param}={payload}"
        lines.append("Content-Type: application/x-www-form-urlencoded")
        lines.append(f"Content-Length: {len(body)}")
        lines.append("")
        lines.append(body)

    return "\n".join(lines)


def _synthesize_http_response(finding: Finding, evidence: dict[str, Any]) -> str:
    if isinstance(evidence.get("http_response"), str) and evidence["http_response"].strip():
        return evidence["http_response"].strip()

    status = evidence.get("http_status") or evidence.get("primary_status")
    status_line = f"HTTP/1.1 {status}" if status is not None else "HTTP/1.1 200 (Observed)"
    lines = [status_line]

    if isinstance(evidence.get("content_type"), str) and evidence["content_type"]:
        lines.append(f"Content-Type: {evidence['content_type']}")
    if isinstance(evidence.get("location"), str) and evidence["location"]:
        lines.append(f"Location: {evidence['location']}")
    if isinstance(evidence.get("acao"), str) and evidence["acao"]:
        lines.append(f"Access-Control-Allow-Origin: {evidence['acao']}")
    if isinstance(evidence.get("acac"), str) and evidence["acac"]:
        lines.append(f"Access-Control-Allow-Credentials: {evidence['acac']}")
    if isinstance(evidence.get("header"), str) and isinstance(evidence.get("header_value"), str):
        lines.append(f"{evidence['header']}: {evidence['header_value']}")
    if isinstance(evidence.get("missing_header"), str):
        lines.append(f"# Missing header: {evidence['missing_header']}")
    if isinstance(evidence.get("set_cookie_masked"), str) and evidence["set_cookie_masked"]:
        lines.append(f"Set-Cookie: {evidence['set_cookie_masked']}")

    snippet = (
        evidence.get("body_preview")
        or evidence.get("matched_excerpt")
        or evidence.get("matched_indicator")
        or evidence.get("matched_error")
        or evidence.get("evaluated_output")
        or evidence.get("canary")
    )
    if snippet:
        lines.append("")
        lines.append(str(snippet)[:600])
    elif finding.scanner_name == "A12":
        proto = evidence.get("protocol_version") or "TLS"
        cipher = evidence.get("cipher_name") or "N/A"
        lines = [f"TLS Handshake: {proto} | Cipher: {cipher}"]
        if evidence.get("not_after"):
            lines.append(f"Certificate Expires: {evidence['not_after']}")

    return "\n".join(lines)


def _synthesize_steps(finding: Finding, evidence: dict[str, Any], poc_curl: str | None) -> list[str]:
    if isinstance(evidence.get("reproduction_steps"), list) and evidence["reproduction_steps"]:
        return [str(s) for s in evidence["reproduction_steps"]]

    url = str(evidence.get("url") or evidence.get("matched_at") or "").strip()
    param = evidence.get("parameter")
    title_l = finding.title.lower()

    if finding.scanner_name in {"A17", "A18", "A19"} and url:
        if "idor" in title_l:
            return [
                f"Authenticate as User A and send a request to {url} (observed HTTP {evidence.get('primary_status', 200)}).",
                f"Replay the exact same request using User B's session credentials (observed HTTP {evidence.get('secondary_status', 200)}).",
                f"Confirm unauthenticated access is rejected (HTTP {evidence.get('unauthenticated_status', 401)}) while User B receives User A's resource.",
            ]
        if "open redirect" in title_l:
            return [
                f"Send a GET request without following redirects to {url}.",
                f"Inspect the HTTP {evidence.get('http_status', 302)} response Location header: {evidence.get('location', '')}.",
                "Confirm the Location header redirects to the untrusted canary host.",
            ]
        if "ssti" in title_l:
            return [
                f"Send a request to {url} with arithmetic template payload '{evidence.get('probe', '{{73*191}}')}' in parameter '{param}'.",
                f"Inspect the HTTP {evidence.get('http_status', 200)} response body for the evaluated result '{evidence.get('evaluated_output', '13943')}'.",
            ]
        return [
            f"Capture a baseline response for parameter '{param or 'input'}' on the target endpoint.",
            f"Send the probe request to {url}.",
            f"Observe the differential indicator in the HTTP {evidence.get('http_status', 200)} response ({evidence.get('matched_error') or evidence.get('matched_indicator') or evidence.get('canary') or 'behavioral change'}).",
        ]

    if finding.scanner_name == "A11" and url:
        if "cors" in title_l:
            return [
                f"Send a GET request to {url} with header 'Origin: {evidence.get('test_origin', 'https://penturion-cors-check.invalid')}'.",
                f"Observe 'Access-Control-Allow-Origin: {evidence.get('acao', '*')}' and 'Access-Control-Allow-Credentials: {evidence.get('acac', 'false')}' in the response.",
            ]
        if "x-forwarded-host" in title_l:
            return [
                f"Send a GET request to {url} with header 'X-Forwarded-Host: {evidence.get('canary', 'penturion-host.invalid')}'.",
                f"Observe the injected host reflected in the response {evidence.get('reflected_in', 'body')}.",
            ]
        if evidence.get("missing_header"):
            return [
                f"Send a GET request to {url}.",
                f"Inspect the HTTP {evidence.get('http_status', 200)} response headers and confirm '{evidence['missing_header']}' is absent.",
            ]
        return [
            f"Send a GET request to {url}.",
            f"Inspect header '{evidence.get('header', 'security header')}' value: {evidence.get('header_value', '')}.",
        ]

    if finding.scanner_name == "A12":
        host = evidence.get("hostname") or url or "target host"
        port = evidence.get("port") or 443
        return [
            f"Initiate a TLS handshake to {host}:{port} (e.g., openssl s_client -connect {host}:{port}).",
            f"Observe negotiated protocol '{evidence.get('protocol_version', 'TLS')}' and cipher '{evidence.get('cipher_name', 'N/A')}'.",
        ]

    if finding.scanner_name == "A15" and url:
        return [
            f"Send a GET request to {url}.",
            f"Inspect the Set-Cookie header for '{evidence.get('cookie', 'cookie')}': {evidence.get('set_cookie_masked', '')}.",
        ]

    if finding.scanner_name in {"A08", "A14", "A16"} and url:
        return [
            f"Send an HTTP request to {url} ({poc_curl or 'see Proof of Concept'}).",
            f"Observe HTTP {evidence.get('http_status', 200)} and the matched signature/content in the response.",
        ]

    if finding.scanner_name == "A13":
        tech = evidence.get("technology") or "detected service"
        cve = evidence.get("cve_id") or "known CVE"
        return [
            f"Fingerprint the target technology/service banner: {tech}.",
            f"Verify version applicability against {cve} and vendor patch level.",
        ]

    return [
        f"Query target resource {url or 'recorded in finding evidence'}.",
        "Inspect the response headers/body to confirm the reported condition.",
    ]


def _classification_for_finding(finding: Finding) -> dict[str, str]:
    title_l = finding.title.lower()
    if "sql" in title_l or "sqli" in title_l:
        return {"cwe": "CWE-89", "owasp": "A03:2021 - Injection"}
    if "xss" in title_l or "reflection" in title_l:
        return {"cwe": "CWE-79", "owasp": "A03:2021 - Injection"}
    if "ssti" in title_l or "template" in title_l:
        return {"cwe": "CWE-1336", "owasp": "A03:2021 - Injection"}
    if "ssrf" in title_l:
        return {"cwe": "CWE-918", "owasp": "A10:2021 - Server-Side Request Forgery"}
    if "traversal" in title_l or "arbitrary file" in title_l:
        return {"cwe": "CWE-22", "owasp": "A01:2021 - Broken Access Control"}
    if "idor" in title_l or "broken access control" in title_l:
        return {"cwe": "CWE-639", "owasp": "A01:2021 - Broken Access Control"}
    if "redirect" in title_l:
        return {"cwe": "CWE-601", "owasp": "A01:2021 - Broken Access Control"}
    if "cors" in title_l:
        return {"cwe": "CWE-942", "owasp": "A05:2021 - Security Misconfiguration"}
    if "csrf" in title_l:
        return {"cwe": "CWE-352", "owasp": "A01:2021 - Broken Access Control"}
    if "cookie" in title_l:
        return {"cwe": "CWE-614" if "secure" in title_l else "CWE-1004", "owasp": "A05:2021 - Security Misconfiguration"}
    if "tls" in title_l or "cipher" in title_l or "certificate" in title_l:
        return {"cwe": "CWE-326", "owasp": "A02:2021 - Cryptographic Failures"}
    if "cve-" in title_l:
        return {"cwe": "CWE-1395", "owasp": "A06:2021 - Vulnerable and Outdated Components"}
    if ".env" in title_l or ".git" in title_l or "secret" in title_l or "key" in title_l:
        return {"cwe": "CWE-200", "owasp": "A05:2021 - Security Misconfiguration"}
    if "header" in title_l or "content-security-policy" in title_l or "strict-transport-security" in title_l:
        return {"cwe": "CWE-693", "owasp": "A05:2021 - Security Misconfiguration"}
    return {"cwe": "CWE-200", "owasp": "A05:2021 - Security Misconfiguration"}


def build_reproduction_and_poc(finding: Finding) -> dict[str, Any]:
    """Return structured steps_to_reproduce, poc_curl, http_request, http_response, and classification."""
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    poc_curl = _build_curl_from_evidence(evidence)
    http_request = _synthesize_http_request(evidence)
    http_response = _synthesize_http_response(finding, evidence)
    steps = _synthesize_steps(finding, evidence, poc_curl)
    return {
        "steps_to_reproduce": steps,
        "poc_curl": poc_curl or "N/A (non-HTTP or passive configuration check)",
        "http_request": http_request,
        "http_response": http_response,
        "classification": _classification_for_finding(finding),
    }
