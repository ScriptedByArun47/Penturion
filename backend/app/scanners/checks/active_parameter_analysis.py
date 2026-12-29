"""A17 Active Parameter Analysis agent (safe non-destructive differential probes + Nuclei DAST)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks.cve_detection import parse_nuclei_jsonl
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_tool_binary
from app.scanners.transport.pinned_http import create_pinned_client


_REDIRECT_PARAM_NAMES = {
    "next",
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "return_to",
    "dest",
    "destination",
    "continue",
    "goto",
}

_SKIP_PATH_FRAGMENTS = (
    "/logout",
    "/signout",
    "/delete",
    "/remove",
    "/destroy",
    "/revoke",
)

_REDIRECT_CANARY_HOST = "penturion-redirect.invalid"
_REDIRECT_CANARY_URL = f"https://{_REDIRECT_CANARY_HOST}/"
_REFLECTION_CANARY = 'penturion9x7"<>'

_IDOR_PARAM_HINTS = {
    "id",
    "user_id",
    "account_id",
    "order_id",
    "profile_id",
    "doc_id",
    "invoice_id",
    "project_id",
}

_DB_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("MySQL syntax error", re.compile(r"You have an error in your SQL syntax|Warning:\s*mysql_fetch_", re.IGNORECASE)),
    ("SQLSTATE error", re.compile(r"SQLSTATE\[[0-9A-Z]+\]", re.IGNORECASE)),
    ("PostgreSQL error", re.compile(r"pg_query\(\)|PostgreSQL.*ERROR", re.IGNORECASE)),
    ("Oracle ORA error", re.compile(r"\bORA-\d{5}\b")),
    ("SQLite error", re.compile(r"SQLite3::|unrecognized token:|near \".*\": syntax error", re.IGNORECASE)),
)

_SSTI_PROBES: tuple[tuple[str, str, str], ...] = (
    ("{{73*191}}", "13943", "Jinja2/Twig/Handlebars"),
    ("${73*191}", "13943", "EL/FreeMarker/Velocity"),
)

_FILE_PARAM_NAMES = {
    "file",
    "path",
    "page",
    "template",
    "doc",
    "document",
    "view",
    "include",
    "dir",
    "folder",
    "filename",
    "load",
}

_TRAVERSAL_PROBES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("../../../../etc/passwd", re.compile(r"root:[^:\n]*:0:0:"), "/etc/passwd"),
    ("..\\..\\..\\..\\windows\\win.ini", re.compile(r"\[fonts\]|\[extensions\]", re.IGNORECASE), "win.ini"),
)

_SSRF_PARAM_NAMES = {
    "url",
    "uri",
    "fetch",
    "webhook",
    "callback",
    "endpoint",
    "target",
    "src",
    "img",
    "image",
    "feed",
    "proxy",
    "dest",
    "destination",
}

_SSRF_CANARY_URL = "https://penturion-ssrf.invalid/probe"
_SSRF_ERROR_RE = re.compile(
    r"(?:penturion-ssrf\.invalid|getaddrinfo|NXDOMAIN|Name or service not known|"
    r"Failed to connect to|Connection refused|nodename nor servname|ECONNREFUSED|ENOTFOUND)",
    re.IGNORECASE,
)

_PATH_ID_RE = re.compile(
    r"(?:/\d+|/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)",
    re.IGNORECASE,
)


def _replace_query_param(url: str, key: str, new_value: str) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = [(k, new_value if k == key else v) for k, v in pairs]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))


class ActiveParameterAnalysisAgent:
    """Safely analyze parameterized GET endpoints for reflection, open redirect, and DB errors."""

    agent_id = "A17"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        max_endpoints: int = 30,
        max_params_per_url: int = 5,
        enable_external_tool: bool = True,
        nuclei_dast_runner: Callable[[list[str], float, int, int], list[str] | None] | None = None,
    ) -> None:
        self._client_factory = client_factory
        self._max_endpoints = max_endpoints
        self._max_params_per_url = max_params_per_url
        self._enable_external_tool = enable_external_tool
        self._nuclei_dast_runner = nuclei_dast_runner

    def _collect_parameterized_urls(self, context: AgentExecutionContext) -> list[str]:
        urls: list[str] = []
        seen: set[str] = set()

        for asset in context.discovered_assets:
            if asset.scope_status not in (None, "in_scope"):
                continue
            if asset.asset_type not in {"endpoint", "url"}:
                continue
            parsed = urlsplit(asset.value)
            if not parsed.query:
                continue
            lower_path = parsed.path.lower()
            if any(frag in lower_path for frag in _SKIP_PATH_FRAGMENTS):
                continue
            try:
                validate_target_in_scope(
                    asset.value,
                    context.authorized_value,
                    context.target_type,
                )
            except ScopeValidationError:
                continue
            if asset.value not in seen:
                seen.add(asset.value)
                urls.append(asset.value)
                if len(urls) >= self._max_endpoints:
                    break

        return urls

    def _collect_post_forms(self, context: AgentExecutionContext) -> list[tuple[str, list[str], bool]]:
        forms: list[tuple[str, list[str], bool]] = []
        seen: set[str] = set()
        for asset in context.discovered_assets:
            if asset.scope_status not in (None, "in_scope"):
                continue
            if asset.asset_type != "endpoint":
                continue
            method = str(asset.metadata.get("method") or "GET").upper()
            raw_params = asset.metadata.get("form_params")
            if method not in {"POST", "PUT", "PATCH"} or not isinstance(raw_params, list) or not raw_params:
                continue
            lower_path = urlsplit(asset.value).path.lower()
            if any(frag in lower_path for frag in _SKIP_PATH_FRAGMENTS):
                continue
            try:
                validate_target_in_scope(
                    asset.value,
                    context.authorized_value,
                    context.target_type,
                )
            except ScopeValidationError:
                continue
            if asset.value not in seen:
                seen.add(asset.value)
                params = [str(p) for p in raw_params if isinstance(p, str) and p.strip()][: self._max_params_per_url]
                if params:
                    is_json = bool(
                        asset.metadata.get("openapi_path")
                        or asset.metadata.get("content_type") == "application/json"
                    )
                    forms.append((asset.value, params, is_json))
                    if len(forms) >= self._max_endpoints:
                        break
        return forms

    def _collect_path_idor_urls(self, context: AgentExecutionContext, already_seen: set[str]) -> list[str]:
        urls: list[str] = []
        seen = set(already_seen)
        for asset in context.discovered_assets:
            if asset.scope_status not in (None, "in_scope"):
                continue
            if asset.asset_type not in {"endpoint", "url"}:
                continue
            parsed = urlsplit(asset.value)
            if parsed.query or not _PATH_ID_RE.search(parsed.path):
                continue
            lower_path = parsed.path.lower()
            if any(frag in lower_path for frag in _SKIP_PATH_FRAGMENTS):
                continue
            try:
                validate_target_in_scope(
                    asset.value,
                    context.authorized_value,
                    context.target_type,
                )
            except ScopeValidationError:
                continue
            if asset.value not in seen:
                seen.add(asset.value)
                urls.append(asset.value)
                if len(urls) >= self._max_endpoints:
                    break
        return urls

    def _run_nuclei_dast(
        self,
        urls: list[str],
        timeout_seconds: float,
        rate_limit: int,
        http_timeout: int,
        auth_headers: dict[str, str] | None = None,
    ) -> list[str] | None:
        if self._nuclei_dast_runner is not None:
            return self._nuclei_dast_runner(urls, timeout_seconds, rate_limit, http_timeout)
        nuclei_bin = resolve_tool_binary("nuclei")
        if not nuclei_bin or not urls:
            return None

        with tempfile.TemporaryDirectory(prefix="penturion-dast-") as tmpdir:
            targets_path = Path(tmpdir) / "urls.txt"
            out_path = Path(tmpdir) / "results.jsonl"
            targets_path.write_text("\n".join(urls) + "\n", encoding="utf-8")

            cmd = [
                nuclei_bin,
                "-l",
                str(targets_path),
                "-dast",
                "-jsonl",
                "-silent",
                "-duc",
                "-rate-limit",
                str(max(1, rate_limit)),
                "-timeout",
                str(max(1, http_timeout)),
                "-o",
                str(out_path),
            ]
            if auth_headers:
                for k, v in auth_headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])
            try:
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(10.0, min(timeout_seconds, 90.0)),
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return None
            if not out_path.is_file():
                return None
            try:
                return out_path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return None

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Active parameter analysis was cancelled.")

        try:
            urls = self._collect_parameterized_urls(context)
            post_forms = self._collect_post_forms(context)
            path_idor_urls = self._collect_path_idor_urls(context, set(urls))
            if not urls and not post_forms and not path_idor_urls:
                return AgentResult(agent_id=self.agent_id, success=True)

            raw_auth = context.metadata.get("auth_headers")
            auth_headers: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_auth.items()}
                if isinstance(raw_auth, dict) and raw_auth
                else None
            )
            raw_sec_auth = context.metadata.get("secondary_auth_headers")
            sec_auth_headers: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_sec_auth.items()}
                if isinstance(raw_sec_auth, dict) and raw_sec_auth
                else None
            )

            findings: list[ScanFinding] = []
            seen_findings: set[tuple[str, str, str]] = set()

            # 1. Optional Nuclei DAST pass when available
            if self._enable_external_tool and self._client_factory is None and urls:
                rate_limit = int(context.metadata.get("requests_per_second") or 15)
                http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
                nuclei_lines = self._run_nuclei_dast(
                    urls,
                    float(context.timeout_seconds),
                    rate_limit,
                    http_timeout,
                    auth_headers=auth_headers,
                )
                if nuclei_lines:
                    findings.extend(parse_nuclei_jsonl(nuclei_lines, context))

            # 2. Pure-Python non-destructive differential probes
            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            factory = self._client_factory or (
                lambda timeout: create_pinned_client(timeout=timeout)
            )

            client = factory(per_request_timeout)
            try:
                for base_url in urls:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("Active parameter analysis was cancelled.")
                    if time.monotonic() >= deadline:
                        break

                    parsed = urlsplit(base_url)
                    hostname = parsed.hostname or ""
                    params = parse_qsl(parsed.query, keep_blank_values=True)[: self._max_params_per_url]
                    if not params:
                        continue

                    # Fetch baseline response once per URL
                    if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                        continue
                    try:
                        baseline_resp = client.get(
                            base_url,
                            headers=auth_headers,
                            follow_redirects=False,
                        )
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

                    baseline_body = baseline_resp.text or ""

                    # Optional two-user IDOR check when both primary & secondary auth headers exist
                    has_idor_param = any(p.lower() in _IDOR_PARAM_HINTS for p, _ in params)
                    if (
                        has_idor_param
                        and auth_headers
                        and sec_auth_headers
                        and baseline_resp.status_code == 200
                        and baseline_body
                    ):
                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                unauth_resp = client.get(base_url, follow_redirects=False)
                                sec_resp = client.get(
                                    base_url,
                                    headers=sec_auth_headers,
                                    follow_redirects=False,
                                )
                                if (
                                    unauth_resp.status_code in (401, 403)
                                    and sec_resp.status_code == 200
                                    and sec_resp.text == baseline_body
                                ):
                                    key = (parsed.path, "idor", "two_user")
                                    if key not in seen_findings:
                                        seen_findings.add(key)
                                        findings.append(
                                            ScanFinding(
                                                title="Potential IDOR / Broken Access Control across user sessions",
                                                severity="high",
                                                description=(
                                                    "An authenticated endpoint returned the same protected resource "
                                                    "to a secondary user session while rejecting unauthenticated requests."
                                                ),
                                                evidence={
                                                    "url": base_url,
                                                    "primary_status": baseline_resp.status_code,
                                                    "secondary_status": sec_resp.status_code,
                                                    "unauthenticated_status": unauth_resp.status_code,
                                                    "confidence": "medium",
                                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                                                },
                                                remediation=(
                                                    "Enforce object-level authorization checks verifying that the "
                                                    "authenticated user owns or is permitted to access the requested ID."
                                                ),
                                            )
                                        )
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(hostname)

                    for param_name, param_value in params:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("Active parameter analysis was cancelled.")
                        if time.monotonic() >= deadline:
                            break

                        # A) Open Redirect check on redirect-style parameters
                        if param_name.lower() in _REDIRECT_PARAM_NAMES:
                            redir_url = _replace_query_param(base_url, param_name, _REDIRECT_CANARY_URL)
                            if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                try:
                                    r_resp = client.get(
                                        redir_url,
                                        headers=auth_headers,
                                        follow_redirects=False,
                                    )
                                    loc = r_resp.headers.get("location", "")
                                    loc_host = (urlsplit(loc).hostname or "").lower()
                                    if 300 <= r_resp.status_code < 400 and loc_host == _REDIRECT_CANARY_HOST:
                                        key = (parsed.path, param_name, "open_redirect")
                                        if key not in seen_findings:
                                            seen_findings.add(key)
                                            findings.append(
                                                ScanFinding(
                                                    title=f"Open redirect via '{param_name}' parameter",
                                                    severity="medium",
                                                    description=(
                                                        f"The '{param_name}' query parameter redirects to an "
                                                        "arbitrary external domain in the Location header."
                                                    ),
                                                    evidence={
                                                        "url": redir_url,
                                                        "parameter": param_name,
                                                        "http_status": r_resp.status_code,
                                                        "location": loc,
                                                        "confidence": "high",
                                                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                                    },
                                                    remediation=(
                                                        "Validate redirect targets against an explicit allowlist "
                                                        "of relative paths or trusted domains."
                                                    ),
                                                )
                                            )
                                except httpx.HTTPError:
                                    pass
                                finally:
                                    context.request_limiter.release(hostname)

                        # B) Unencoded HTML reflection canary check
                        refl_url = _replace_query_param(base_url, param_name, _REFLECTION_CANARY)
                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                x_resp = client.get(
                                    refl_url,
                                    headers=auth_headers,
                                    follow_redirects=False,
                                )
                                x_ctype = x_resp.headers.get("content-type", "").lower()
                                x_body = x_resp.text or ""
                                if (
                                    "text/html" in x_ctype
                                    and _REFLECTION_CANARY in x_body
                                    and _REFLECTION_CANARY not in baseline_body
                                ):
                                    key = (parsed.path, param_name, "reflected_input")
                                    if key not in seen_findings:
                                        seen_findings.add(key)
                                        findings.append(
                                            ScanFinding(
                                                title=f"Unencoded input reflection in '{param_name}' (XSS risk)",
                                                severity="medium",
                                                description=(
                                                    f"Input supplied to '{param_name}' is reflected unescaped "
                                                    "in an HTML response without output encoding."
                                                ),
                                                evidence={
                                                    "url": refl_url,
                                                    "parameter": param_name,
                                                    "canary": _REFLECTION_CANARY,
                                                    "http_status": x_resp.status_code,
                                                    "content_type": x_ctype,
                                                    "confidence": "high",
                                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                                },
                                                remediation=(
                                                    "Apply context-aware HTML output encoding and enforce a "
                                                    "strict Content-Security-Policy."
                                                ),
                                            )
                                        )
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(hostname)

                        # C) Differential DB error disclosure check (quote syntax probe)
                        sqli_url = _replace_query_param(base_url, param_name, "'")
                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                s_resp = client.get(
                                    sqli_url,
                                    headers=auth_headers,
                                    follow_redirects=False,
                                )
                                s_body = s_resp.text or ""
                                for label, pattern in _DB_ERROR_PATTERNS:
                                    if pattern.search(s_body) and not pattern.search(baseline_body):
                                        key = (parsed.path, param_name, f"db_error:{label}")
                                        if key not in seen_findings:
                                            seen_findings.add(key)
                                            findings.append(
                                                ScanFinding(
                                                    title=f"Database error triggered via '{param_name}' (SQLi risk)",
                                                    severity="high",
                                                    description=(
                                                        f"A syntax probe on '{param_name}' triggered a {label} "
                                                        "not present in the baseline response."
                                                    ),
                                                    evidence={
                                                        "url": sqli_url,
                                                        "parameter": param_name,
                                                        "matched_error": label,
                                                        "http_status": s_resp.status_code,
                                                        "confidence": "high",
                                                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                                    },
                                                    remediation=(
                                                        "Use parameterized queries / prepared statements and "
                                                        "suppress raw database error messages."
                                                    ),
                                                )
                                            )
                                        break
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(hostname)

                        # D) Boolean-differential blind SQLi check (when no DB error was already flagged)
                        already_sqli = any(
                            k[0] == parsed.path and k[1] == param_name and k[2].startswith("db_error:")
                            for k in seen_findings
                        )
                        if not already_sqli and baseline_resp.status_code == 200 and param_value:
                            if param_value.isdigit():
                                true_val = f"{param_value} AND 1=1"
                                false_val = f"{param_value} AND 1=2"
                            else:
                                true_val = f"{param_value}' AND '1'='1"
                                false_val = f"{param_value}' AND '1'='2"
                            true_url = _replace_query_param(base_url, param_name, true_val)
                            false_url = _replace_query_param(base_url, param_name, false_val)

                            true_resp: httpx.Response | None = None
                            false_resp: httpx.Response | None = None
                            if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                try:
                                    true_resp = client.get(true_url, headers=auth_headers, follow_redirects=False)
                                except httpx.HTTPError:
                                    true_resp = None
                                finally:
                                    context.request_limiter.release(hostname)

                            if true_resp is not None and context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                try:
                                    false_resp = client.get(false_url, headers=auth_headers, follow_redirects=False)
                                except httpx.HTTPError:
                                    false_resp = None
                                finally:
                                    context.request_limiter.release(hostname)

                            if true_resp is not None and false_resp is not None:
                                t_body = true_resp.text or ""
                                f_body = false_resp.text or ""
                                base_len = len(baseline_body)
                                t_close = (
                                    true_resp.status_code == 200
                                    and abs(len(t_body) - base_len) <= max(32, int(base_len * 0.1))
                                )
                                f_differs = (
                                    false_resp.status_code != true_resp.status_code
                                    or abs(len(f_body) - len(t_body)) > max(40, int(len(t_body) * 0.2))
                                )
                                if t_close and f_differs and t_body != f_body:
                                    key = (parsed.path, param_name, "blind_sqli_boolean")
                                    if key not in seen_findings:
                                        seen_findings.add(key)
                                        findings.append(
                                            ScanFinding(
                                                title=f"Potential boolean-based blind SQLi in '{param_name}'",
                                                severity="high",
                                                description=(
                                                    f"Parameter '{param_name}' produced a baseline-matching response for a "
                                                    "TRUE SQL condition and a divergent response for a FALSE condition."
                                                ),
                                                evidence={
                                                    "url": true_url,
                                                    "false_url": false_url,
                                                    "parameter": param_name,
                                                    "baseline_length": base_len,
                                                    "true_status": true_resp.status_code,
                                                    "true_length": len(t_body),
                                                    "false_status": false_resp.status_code,
                                                    "false_length": len(f_body),
                                                    "confidence": "medium",
                                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                                },
                                                remediation=(
                                                    "Use parameterized queries / prepared statements for all SQL inputs."
                                                ),
                                            )
                                        )

                        # E) Server-Side Template Injection (SSTI) arithmetic probe
                        for probe_expr, expected_val, engine_hint in _SSTI_PROBES:
                            ssti_url = _replace_query_param(base_url, param_name, probe_expr)
                            if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                try:
                                    ssti_resp = client.get(ssti_url, headers=auth_headers, follow_redirects=False)
                                    ssti_body = ssti_resp.text or ""
                                    if (
                                        expected_val in ssti_body
                                        and expected_val not in baseline_body
                                        and "73*191" not in ssti_body
                                    ):
                                        key = (parsed.path, param_name, "ssti")
                                        if key not in seen_findings:
                                            seen_findings.add(key)
                                            findings.append(
                                                ScanFinding(
                                                    title=f"Potential Server-Side Template Injection (SSTI) in '{param_name}'",
                                                    severity="critical",
                                                    description=(
                                                        f"The arithmetic template payload '{probe_expr}' in '{param_name}' "
                                                        f"was evaluated to '{expected_val}' ({engine_hint})."
                                                    ),
                                                    evidence={
                                                        "url": ssti_url,
                                                        "parameter": param_name,
                                                        "probe": probe_expr,
                                                        "evaluated_output": expected_val,
                                                        "engine_hint": engine_hint,
                                                        "http_status": ssti_resp.status_code,
                                                        "confidence": "high",
                                                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                                    },
                                                    remediation=(
                                                        "Never pass unsanitized user input into template strings; "
                                                        "use sandboxed templates and pass user data strictly as context variables."
                                                    ),
                                                )
                                            )
                                        break
                                except httpx.HTTPError:
                                    pass
                                finally:
                                    context.request_limiter.release(hostname)

                        # F) Path traversal probe on file/path-like parameters
                        if param_name.lower() in _FILE_PARAM_NAMES:
                            for payload, pattern, target_file in _TRAVERSAL_PROBES:
                                trav_url = _replace_query_param(base_url, param_name, payload)
                                if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                    try:
                                        t_resp = client.get(trav_url, headers=auth_headers, follow_redirects=False)
                                        t_body = t_resp.text or ""
                                        if pattern.search(t_body) and not pattern.search(baseline_body):
                                            key = (parsed.path, param_name, "path_traversal")
                                            if key not in seen_findings:
                                                seen_findings.add(key)
                                                findings.append(
                                                    ScanFinding(
                                                        title=f"Path traversal / arbitrary file read via '{param_name}'",
                                                        severity="high",
                                                        description=(
                                                            f"Parameter '{param_name}' allowed reading '{target_file}' "
                                                            "via directory traversal sequences."
                                                        ),
                                                        evidence={
                                                            "url": trav_url,
                                                            "parameter": param_name,
                                                            "payload": payload,
                                                            "matched_file": target_file,
                                                            "http_status": t_resp.status_code,
                                                            "confidence": "high",
                                                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                                        },
                                                        remediation=(
                                                            "Validate file paths against an explicit allowlist or resolve "
                                                            "canonical paths within a confined base directory."
                                                        ),
                                                    )
                                                )
                                            break
                                    except httpx.HTTPError:
                                        pass
                                    finally:
                                        context.request_limiter.release(hostname)

                        # G) SSRF-candidate outbound fetch error probe
                        if param_name.lower() in _SSRF_PARAM_NAMES:
                            ssrf_url = _replace_query_param(base_url, param_name, _SSRF_CANARY_URL)
                            if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                try:
                                    ssrf_resp = client.get(ssrf_url, headers=auth_headers, follow_redirects=False)
                                    ssrf_body = ssrf_resp.text or ""
                                    m = _SSRF_ERROR_RE.search(ssrf_body)
                                    if m and not _SSRF_ERROR_RE.search(baseline_body):
                                        key = (parsed.path, param_name, "ssrf_candidate")
                                        if key not in seen_findings:
                                            seen_findings.add(key)
                                            findings.append(
                                                ScanFinding(
                                                    title=f"Potential SSRF via '{param_name}' parameter",
                                                    severity="high",
                                                    description=(
                                                        f"Supplying an external URL to '{param_name}' triggered an "
                                                        f"outbound connection/DNS error ('{m.group(0)}'), indicating server-side fetching."
                                                    ),
                                                    evidence={
                                                        "url": ssrf_url,
                                                        "parameter": param_name,
                                                        "canary_url": _SSRF_CANARY_URL,
                                                        "matched_indicator": m.group(0),
                                                        "http_status": ssrf_resp.status_code,
                                                        "confidence": "high",
                                                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                                                    },
                                                    remediation=(
                                                        "Validate user-supplied URLs against an explicit allowlist of "
                                                        "schemes and hostnames, and block private/loopback/link-local IP ranges."
                                                    ),
                                                )
                                            )
                                except httpx.HTTPError:
                                    pass
                                finally:
                                    context.request_limiter.release(hostname)

                # 3. POST form & JSON API body parameter testing (discovered by A05 / A08 OpenAPI)
                for form_url, form_params, is_json in post_forms:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("Active parameter analysis was cancelled.")
                    if time.monotonic() >= deadline:
                        break
                    parsed = urlsplit(form_url)
                    hostname = parsed.hostname or ""
                    base_data = {p: "test" for p in form_params}

                    if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                        continue
                    try:
                        base_post = client.post(
                            form_url,
                            json=base_data if is_json else None,
                            data=None if is_json else base_data,
                            headers=auth_headers,
                            follow_redirects=False,
                        )
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

                    base_post_body = base_post.text or ""
                    for param_name in form_params:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("Active parameter analysis was cancelled.")
                        if time.monotonic() >= deadline:
                            break

                        refl_data = {**base_data, param_name: _REFLECTION_CANARY}
                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                xp = client.post(
                                    form_url,
                                    json=refl_data if is_json else None,
                                    data=None if is_json else refl_data,
                                    headers=auth_headers,
                                    follow_redirects=False,
                                )
                                x_ctype = xp.headers.get("content-type", "").lower()
                                x_body = xp.text or ""
                                if (
                                    "text/html" in x_ctype
                                    and _REFLECTION_CANARY in x_body
                                    and _REFLECTION_CANARY not in base_post_body
                                ):
                                    key = (parsed.path, param_name, "post_reflected_input")
                                    if key not in seen_findings:
                                        seen_findings.add(key)
                                        findings.append(
                                            ScanFinding(
                                                title=f"Unencoded POST input reflection in '{param_name}' (XSS risk)",
                                                severity="medium",
                                                description=(
                                                    f"POST form parameter '{param_name}' is reflected unescaped "
                                                    "in an HTML response."
                                                ),
                                                evidence={
                                                    "url": form_url,
                                                    "method": "POST",
                                                    "parameter": param_name,
                                                    "canary": _REFLECTION_CANARY,
                                                    "http_status": xp.status_code,
                                                    "confidence": "high",
                                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                                },
                                                remediation="Apply context-aware HTML output encoding on POST parameters.",
                                            )
                                        )
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(hostname)

                        sqli_data = {**base_data, param_name: "'"}
                        if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            try:
                                sp = client.post(
                                    form_url,
                                    json=sqli_data if is_json else None,
                                    data=None if is_json else sqli_data,
                                    headers=auth_headers,
                                    follow_redirects=False,
                                )
                                s_body = sp.text or ""
                                for label, pattern in _DB_ERROR_PATTERNS:
                                    if pattern.search(s_body) and not pattern.search(base_post_body):
                                        key = (parsed.path, param_name, f"post_db_error:{label}")
                                        if key not in seen_findings:
                                            seen_findings.add(key)
                                            findings.append(
                                                ScanFinding(
                                                    title=f"Database error triggered via POST '{param_name}' (SQLi risk)",
                                                    severity="high",
                                                    description=(
                                                        f"A syntax probe on POST parameter '{param_name}' triggered a {label}."
                                                    ),
                                                    evidence={
                                                        "url": form_url,
                                                        "method": "POST",
                                                        "parameter": param_name,
                                                        "matched_error": label,
                                                        "http_status": sp.status_code,
                                                        "confidence": "high",
                                                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                                    },
                                                    remediation="Use parameterized queries / prepared statements for POST inputs.",
                                                )
                                            )
                                        break
                            except httpx.HTTPError:
                                pass
                            finally:
                                context.request_limiter.release(hostname)

                # 4. Path-segment IDOR checks (e.g. /api/orders/42 without query string)
                if auth_headers and sec_auth_headers:
                    for path_url in path_idor_urls:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("Active parameter analysis was cancelled.")
                        if time.monotonic() >= deadline:
                            break
                        parsed = urlsplit(path_url)
                        hostname = parsed.hostname or ""
                        if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            continue
                        try:
                            prim_resp = client.get(path_url, headers=auth_headers, follow_redirects=False)
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)

                        if prim_resp.status_code != 200 or not prim_resp.text:
                            continue

                        if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            continue
                        try:
                            sec_resp = client.get(path_url, headers=sec_auth_headers, follow_redirects=False)
                            unauth_resp = client.get(path_url, follow_redirects=False)
                            if (
                                sec_resp.status_code == 200
                                and unauth_resp.status_code in {401, 403}
                                and sec_resp.text == prim_resp.text
                            ):
                                key = (parsed.path, "path_idor", "two_user")
                                if key not in seen_findings:
                                    seen_findings.add(key)
                                    findings.append(
                                        ScanFinding(
                                            title="Potential IDOR / Broken Access Control on path resource",
                                            severity="high",
                                            description=(
                                                "An authenticated REST path containing a resource identifier returned the "
                                                "same protected resource to a secondary user session while rejecting unauthenticated requests."
                                            ),
                                            evidence={
                                                "url": path_url,
                                                "primary_status": prim_resp.status_code,
                                                "secondary_status": sec_resp.status_code,
                                                "unauthenticated_status": unauth_resp.status_code,
                                                "confidence": "medium",
                                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                                            },
                                            remediation=(
                                                "Enforce object-level authorization checks verifying that the "
                                                "authenticated user owns or is permitted to access the requested resource ID."
                                            ),
                                        )
                                    )
                        except httpx.HTTPError:
                            pass
                        finally:
                            context.request_limiter.release(hostname)

            finally:
                client.close()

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
                error=f"Active parameter analysis failed: {exc}",
            )
