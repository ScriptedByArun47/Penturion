"""A11 Security Headers & CORS Analysis agent."""

from __future__ import annotations

import re
from typing import Callable
from urllib.parse import urlsplit

import httpx

from app.scanners.adapters.http_scanner import SECURITY_HEADERS
from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.transport.pinned_http import create_pinned_client


_MIN_HSTS_MAX_AGE = 15552000  # 180 days
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_UNTRUSTED_CORS_ORIGIN = "https://penturion-cors-check.invalid"
_HOST_HEADER_CANARY = "penturion-host.invalid"

_EXTRA_SECURITY_HEADERS: dict[str, tuple[str, str, str]] = {
    "x-frame-options": (
        "Missing X-Frame-Options header",
        "X-Frame-Options helps protect against clickjacking attacks when CSP frame-ancestors is not set.",
        "low",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy header",
        "Referrer-Policy controls how much referrer information is included with requests.",
        "informational",
    ),
    "permissions-policy": (
        "Missing Permissions-Policy header",
        "Permissions-Policy restricts access to browser features such as camera, microphone, and geolocation.",
        "informational",
    ),
}


def _parse_csp_directives(csp_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def _check_weak_csp(url: str, csp_value: str, status_code: int) -> ScanFinding | None:
    directives = _parse_csp_directives(csp_value)
    script_sources = directives.get("script-src") or directives.get("default-src") or []
    weak_tokens: list[str] = []

    for token in ("'unsafe-inline'", "'unsafe-eval'", "*"):
        if token in script_sources:
            weak_tokens.append(token)

    if not weak_tokens:
        return None

    return ScanFinding(
        title="Weak Content-Security-Policy configuration",
        severity="low",
        description=(
            "The Content-Security-Policy header permits permissive script execution "
            f"({', '.join(weak_tokens)}), reducing protection against XSS."
        ),
        evidence={
            "url": url,
            "header": "content-security-policy",
            "header_value": csp_value,
            "weak_directives": weak_tokens,
            "http_status": status_code,
            "confidence": "high",
        },
        remediation=(
            "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' from script-src "
            "and use nonces or hashes instead."
        ),
    )


def _check_weak_hsts(url: str, hsts_value: str, status_code: int) -> ScanFinding | None:
    match = _HSTS_MAX_AGE_RE.search(hsts_value)
    max_age = int(match.group(1)) if match else None
    if max_age is not None and max_age >= _MIN_HSTS_MAX_AGE:
        return None

    return ScanFinding(
        title="Weak Strict-Transport-Security max-age",
        severity="low",
        description=(
            "The Strict-Transport-Security header has a missing or short max-age "
            f"({max_age if max_age is not None else 'missing'}s; recommended >= {_MIN_HSTS_MAX_AGE}s)."
        ),
        evidence={
            "url": url,
            "header": "strict-transport-security",
            "header_value": hsts_value,
            "max_age_seconds": max_age,
            "http_status": status_code,
            "confidence": "high",
        },
        remediation=(
            "Configure Strict-Transport-Security with max-age=31536000; includeSubDomains."
        ),
    )


class SecurityHeadersAgent:
    """Analyze HTTP security headers, weak CSP/HSTS values, and CORS misconfigurations."""

    agent_id = "A11"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory

    def _check_cors(
        self,
        origin_urls: list[tuple[str, str]],
        context: AgentExecutionContext,
    ) -> list[ScanFinding]:
        if not origin_urls:
            return []

        per_request_timeout = min(10.0, float(context.timeout_seconds))
        factory = self._client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        findings: list[ScanFinding] = []
        client = factory(per_request_timeout)
        try:
            for origin, url in origin_urls:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("CORS analysis was cancelled.")

                hostname = urlsplit(url).hostname or ""
                for test_origin in (_UNTRUSTED_CORS_ORIGIN, "null"):
                    if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                        continue
                    try:
                        resp = client.get(url, headers={"Origin": test_origin})
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

                    acao = (resp.headers.get("access-control-allow-origin") or "").strip()
                    acac = (resp.headers.get("access-control-allow-credentials") or "").strip().lower()

                    if acao == test_origin:
                        with_creds = acac == "true"
                        is_null = test_origin == "null"
                        findings.append(
                            ScanFinding(
                                title=(
                                    "CORS null origin allowed with credentials"
                                    if is_null and with_creds
                                    else "CORS null origin allowed"
                                    if is_null
                                    else "CORS arbitrary origin reflection with credentials"
                                    if with_creds
                                    else "CORS arbitrary origin reflection"
                                ),
                                severity="high" if with_creds else "medium",
                                description=(
                                    f"The server trusts Origin '{test_origin}' in Access-Control-Allow-Origin"
                                    + (" alongside Access-Control-Allow-Credentials: true." if with_creds else ".")
                                ),
                                evidence={
                                    "url": url,
                                    "origin": origin,
                                    "test_origin": test_origin,
                                    "acao": acao,
                                    "acac": acac or "false",
                                    "http_status": resp.status_code,
                                    "confidence": "high",
                                    "cvss_vector": (
                                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
                                        if with_creds
                                        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"
                                    ),
                                },
                                remediation=(
                                    "Validate the Origin header against an explicit allowlist of "
                                    "trusted domains and never trust the 'null' origin."
                                ),
                            )
                        )
                        break
        finally:
            client.close()
        return findings

    def _check_host_header_injection(
        self,
        origin_urls: list[tuple[str, str]],
        context: AgentExecutionContext,
    ) -> list[ScanFinding]:
        if not origin_urls:
            return []

        per_request_timeout = min(10.0, float(context.timeout_seconds))
        factory = self._client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        findings: list[ScanFinding] = []
        client = factory(per_request_timeout)
        try:
            for origin, url in origin_urls:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("Host header analysis was cancelled.")
                hostname = urlsplit(url).hostname or ""
                if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                    continue
                try:
                    resp = client.get(
                        url,
                        headers={"X-Forwarded-Host": _HOST_HEADER_CANARY},
                        follow_redirects=False,
                    )
                except httpx.HTTPError:
                    continue
                finally:
                    context.request_limiter.release(hostname)

                loc = resp.headers.get("location", "")
                body = resp.text or ""
                reflected_in = (
                    "location"
                    if _HOST_HEADER_CANARY in loc
                    else "body"
                    if _HOST_HEADER_CANARY in body
                    else None
                )
                if reflected_in is not None:
                    findings.append(
                        ScanFinding(
                            title="Host header / X-Forwarded-Host reflection detected",
                            severity="medium",
                            description=(
                                f"The server reflected an untrusted X-Forwarded-Host header "
                                f"in the HTTP {reflected_in}, indicating potential cache poisoning or link-hijacking risk."
                            ),
                            evidence={
                                "url": url,
                                "origin": origin,
                                "header": "X-Forwarded-Host",
                                "canary": _HOST_HEADER_CANARY,
                                "reflected_in": reflected_in,
                                "http_status": resp.status_code,
                                "confidence": "high",
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            },
                            remediation=(
                                "Ignore untrusted X-Forwarded-Host headers or validate Host and "
                                "forwarded-host values against an explicit allowlist."
                            ),
                        )
                    )
        finally:
            client.close()
        return findings

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Security headers analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            seen: set[tuple[str, str]] = set()
            cors_targets: list[tuple[str, str]] = []
            seen_origins: set[str] = set()

            for url, response in responses:
                if 300 <= response.status_code < 400:
                    continue

                parsed = urlsplit(url)
                origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
                is_https = parsed.scheme.lower() == "https"

                if origin not in seen_origins:
                    seen_origins.add(origin)
                    cors_targets.append((origin, url))

                present_headers = {
                    h: response.headers.get(h)
                    for h in SECURITY_HEADERS
                    if h in response.headers
                }

                for header, (title, description) in SECURITY_HEADERS.items():
                    if header == "strict-transport-security" and not is_https:
                        continue

                    if header not in response.headers:
                        key = (origin, f"missing:{header}")
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            ScanFinding(
                                title=title,
                                severity="low",
                                description=description,
                                evidence={
                                    "url": url,
                                    "missing_header": header,
                                    "http_status": response.status_code,
                                    "content_type": response.headers.get("content-type", ""),
                                    "present_security_headers": present_headers,
                                    "confidence": "high",
                                },
                                remediation=(
                                    f"Configure the {header} response header "
                                    "on production HTTP responses."
                                ),
                            )
                        )

                csp_val = response.headers.get("content-security-policy")
                csp_directives = _parse_csp_directives(csp_val) if csp_val else {}

                for header, (title, description, sev) in _EXTRA_SECURITY_HEADERS.items():
                    if header == "x-frame-options" and "frame-ancestors" in csp_directives:
                        continue
                    if header not in response.headers:
                        key = (origin, f"missing:{header}")
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            ScanFinding(
                                title=title,
                                severity=sev,
                                description=description,
                                evidence={
                                    "url": url,
                                    "missing_header": header,
                                    "http_status": response.status_code,
                                    "confidence": "high",
                                },
                                remediation=f"Configure the {header} response header on production HTTP responses.",
                            )
                        )

                if csp_val and (origin, "weak:csp") not in seen:
                    weak_csp = _check_weak_csp(url, csp_val, response.status_code)
                    if weak_csp is not None:
                        seen.add((origin, "weak:csp"))
                        findings.append(weak_csp)

                hsts_val = response.headers.get("strict-transport-security")
                if is_https and hsts_val and (origin, "weak:hsts") not in seen:
                    weak_hsts = _check_weak_hsts(url, hsts_val, response.status_code)
                    if weak_hsts is not None:
                        seen.add((origin, "weak:hsts"))
                        findings.append(weak_hsts)

            findings.extend(self._check_cors(cors_targets, context))
            findings.extend(self._check_host_header_injection(cors_targets, context))

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Security headers analysis failed: {exc}",
            )
