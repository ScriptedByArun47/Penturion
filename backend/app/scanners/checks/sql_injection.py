"""A18 SQL Injection Detection Agent (SQLMap CLI + Python baseline/boolean/time fallback)."""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from app.findings.cvss import calculate_cvss31_base_score
from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import format_http_exchange
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.parameter_discovery import collect_normalized_parameters
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_tool_binary
from app.scanners.transport.pinned_http import create_pinned_client

logger = logging.getLogger(__name__)


_SKIP_PATH_FRAGMENTS = (
    "/logout",
    "/signout",
    "/delete",
    "/remove",
    "/destroy",
    "/revoke",
)

_DB_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "MySQL / MariaDB syntax error",
        re.compile(
            r"You have an error in your SQL syntax|Warning:\s*mysql_fetch_|mysqli_sql_exception",
            re.IGNORECASE,
        ),
    ),
    ("SQLSTATE error", re.compile(r"SQLSTATE\[[0-9A-Z]+\]", re.IGNORECASE)),
    (
        "PostgreSQL error",
        re.compile(r"pg_query\(\)|PostgreSQL.*ERROR|PSQLException", re.IGNORECASE),
    ),
    ("MSSQL error", re.compile(r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server", re.IGNORECASE)),
    ("Oracle ORA error", re.compile(r"\bORA-\d{5}\b")),
    (
        "SQLite error",
        re.compile(
            r"SQLite3::|sqlite3\.OperationalError|unrecognized token:|near \".*\": syntax error",
            re.IGNORECASE,
        ),
    ),
)

_SYNTAX_PROBES: tuple[str, ...] = ("'", '"', "')")

_SQLMAP_PARAM_RE = re.compile(r"^Parameter:\s+([^\s(]+)\s*\((GET|POST|URI|HEADER|COOKIE)\)", re.IGNORECASE)
_SQLMAP_TYPE_RE = re.compile(r"^\s*Type:\s+(.+)$", re.IGNORECASE)
_SQLMAP_TITLE_RE = re.compile(r"^\s*Title:\s+(.+)$", re.IGNORECASE)
_SQLMAP_PAYLOAD_RE = re.compile(r"^\s*Payload:\s+(.+)$", re.IGNORECASE)
_SQLI_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _finding_id(agent_id: str, *parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:10]
    return f"{agent_id}-{digest}"


def parse_sqlmap_output(
    stdout: str,
    target_url: str,
    default_method: str,
    context: AgentExecutionContext,
) -> list[ScanFinding]:
    """Parse SQLMap stdout into validated, deduplicated Penturion ScanFindings."""
    try:
        validate_target_in_scope(target_url, context.authorized_value, context.target_type)
    except ScopeValidationError:
        return []

    parsed_url = urlsplit(target_url)
    host = parsed_url.netloc
    path = parsed_url.path or "/"
    if parsed_url.query:
        path = f"{path}?{parsed_url.query}"

    findings: list[ScanFinding] = []
    seen_params: set[tuple[str, str, str]] = set()

    current_param: str | None = None
    current_method = default_method.upper()
    current_type: str | None = None
    current_title: str | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.rstrip()
        pm = _SQLMAP_PARAM_RE.match(line.strip())
        if pm:
            current_param = pm.group(1).strip()
            loc = pm.group(2).upper()
            current_method = "POST" if loc == "POST" else default_method.upper()
            current_type = None
            current_title = None
            continue

        if current_param is None:
            continue

        tm = _SQLMAP_TYPE_RE.match(line)
        if tm:
            current_type = tm.group(1).strip()
            continue

        tlm = _SQLMAP_TITLE_RE.match(line)
        if tlm:
            current_title = tlm.group(1).strip()
            continue

        plm = _SQLMAP_PAYLOAD_RE.match(line)
        if plm and current_type:
            payload = plm.group(1).strip()
            dedup_key = (parsed_url.path, current_param, current_method)
            if dedup_key in seen_params:
                continue
            seen_params.add(dedup_key)

            title = f"SQL Injection ({current_type}) in {current_method} parameter '{current_param}'"
            cvss_score = calculate_cvss31_base_score(_SQLI_CVSS)
            remediation = (
                "Use parameterized queries / prepared statements for all database access "
                "and enforce strict server-side input validation."
            )
            req_preview = f"{current_method} {path} HTTP/1.1\nHost: {host}"
            if current_method == "POST":
                req_preview += f"\nContent-Type: application/x-www-form-urlencoded\n\n{payload}"
            resp_preview = (
                f"SQLMap verified {current_type}\n"
                f"Title: {current_title or current_type}\n"
                f"Payload: {payload}"
            )
            findings.append(
                ScanFinding(
                    title=title,
                    severity="high",
                    description=(
                        f"SQLMap confirmed {current_type} SQL injection in {current_method} parameter "
                        f"'{current_param}' ({current_title or 'verified payload'})."
                    ),
                    evidence={
                        "finding_id": _finding_id("A18", parsed_url.path, current_param, current_method),
                        "vulnerability_name": title,
                        "target_url": target_url,
                        "url": target_url,
                        "http_method": current_method,
                        "method": current_method,
                        "parameter": current_param,
                        "category": "SQL Injection",
                        "cvss_score": cvss_score,
                        "cvss_vector": _SQLI_CVSS,
                        "confidence": "high",
                        "detection_tool": "sqlmap",
                        "detection_technique": current_type,
                        "detection_type": current_type.lower().replace(" ", "_"),
                        "validation_status": "confirmed",
                        "payload": payload,
                        "sqlmap_title": current_title,
                        "http_request": req_preview,
                        "http_response": resp_preview,
                        "reproduction_steps": [
                            f"Target {current_method} {target_url} on parameter '{current_param}'.",
                            f"Supply SQLMap-verified {current_type} payload: {payload}",
                            f"Observe confirmed injection behavior ({current_title or current_type}).",
                        ],
                        "remediation_recommendation": remediation,
                    },
                    remediation=remediation,
                )
            )
            current_type = None
            current_title = None

    return findings


def _replace_query_param(url: str, key: str, new_value: str) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = [(k, new_value if k == key else v) for k, v in pairs]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))


def _match_db_error(body: str, baseline_body: str) -> str | None:
    for label, pattern in _DB_ERROR_PATTERNS:
        if pattern.search(body) and not pattern.search(baseline_body):
            return label
    return None


def _is_close_response(
    resp: httpx.Response,
    baseline_status: int,
    baseline_len: int,
) -> bool:
    if resp.status_code != baseline_status:
        return False
    body_len = len(resp.text or "")
    tolerance = max(32, int(baseline_len * 0.1))
    return abs(body_len - baseline_len) <= tolerance


def _is_divergent_response(
    false_resp: httpx.Response,
    true_resp: httpx.Response,
) -> bool:
    t_body = true_resp.text or ""
    f_body = false_resp.text or ""
    if f_body == t_body and false_resp.status_code == true_resp.status_code:
        return False
    if false_resp.status_code != true_resp.status_code:
        return True
    diff = abs(len(f_body) - len(t_body))
    return diff > max(24, int(len(t_body) * 0.15))


class SQLInjectionDetectionAgent:
    """Dedicated SQL Injection detection agent with baseline comparison & repeatability validation."""

    agent_id = "A18"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        max_endpoints: int = 30,
        max_params_per_url: int = 6,
        time_delay_seconds: float = 2.0,
        clock: Callable[[], float] | None = None,
        enable_external_tool: bool = True,
        sqlmap_runner: Callable[[str, str, str | None, dict[str, str] | None, float], str | None] | None = None,
    ) -> None:
        self._client_factory = client_factory
        self._max_endpoints = max_endpoints
        self._max_params_per_url = max_params_per_url
        self._time_delay_seconds = max(0.2, min(float(time_delay_seconds), 5.0))
        self._clock = clock or time.monotonic
        self._enable_external_tool = enable_external_tool
        self._sqlmap_runner = sqlmap_runner

    def _run_sqlmap(
        self,
        *,
        url: str,
        method: str,
        post_data: str | None,
        auth_headers: dict[str, str] | None,
        timeout_seconds: float,
        http_timeout: int,
        delay_seconds: float,
    ) -> str | None:
        """Run SQLMap safely with non-destructive techniques (BEUT) and strict timeout."""
        if self._sqlmap_runner is not None:
            return self._sqlmap_runner(url, method, post_data, auth_headers, timeout_seconds)

        sqlmap_bin = resolve_tool_binary("sqlmap")
        if not sqlmap_bin:
            return None

        with tempfile.TemporaryDirectory(prefix="penturion-sqlmap-") as tmpdir:
            cmd = [
                sqlmap_bin,
                "-u",
                url,
                "--batch",
                "--disable-coloring",
                "--flush-session",
                "--level=1",
                "--risk=1",
                "--technique=BEUT",
                "--retries=1",
                "--timeout",
                str(max(3, min(http_timeout, 20))),
                "--output-dir",
                tmpdir,
            ]
            if delay_seconds > 0:
                cmd.extend(["--delay", f"{min(delay_seconds, 2.0):.2f}"])
            if method.upper() == "POST" and post_data:
                cmd.extend(["--data", post_data])
            if auth_headers:
                hdr_str = "\n".join(f"{k}: {v}" for k, v in auth_headers.items())
                cmd.extend(["--headers", hdr_str])

            logger.info("Running SQLMap (%s) against %s", method.upper(), urlsplit(url).path or "/")
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(10.0, min(timeout_seconds, 60.0)),
                    check=False,
                )
                return proc.stdout or ""
            except subprocess.TimeoutExpired:
                logger.warning("SQLMap timed out on %s", url)
                return None
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning("SQLMap execution failed on %s: %s", url, exc)
                return None

    def _collect_get_targets(self, context: AgentExecutionContext) -> list[str]:
        urls: list[str] = []
        seen: set[str] = set()
        for param in collect_normalized_parameters(
            context,
            max_endpoints=self._max_endpoints,
            max_params_per_url=self._max_params_per_url,
        ):
            if param.method == "GET" and param.target_url not in seen:
                seen.add(param.target_url)
                urls.append(param.target_url)
        return urls

    def _collect_post_targets(
        self, context: AgentExecutionContext
    ) -> list[tuple[str, str, dict[str, Any], bool]]:
        grouped: dict[tuple[str, str], tuple[dict[str, Any], bool]] = {}
        for param in collect_normalized_parameters(
            context,
            max_endpoints=self._max_endpoints,
            max_params_per_url=self._max_params_per_url,
        ):
            if param.method not in {"POST", "PUT", "PATCH"}:
                continue
            key = (param.method, param.target_url)
            if key not in grouped:
                grouped[key] = ({}, param.content_type == "application/json")
            defaults, is_json = grouped[key]
            if len(defaults) < self._max_params_per_url:
                defaults[param.name] = param.value
        return [(m, u, d, j) for (m, u), (d, j) in grouped.items() if d]

    def _timed_request(
        self,
        client: httpx.Client,
        context: AgentExecutionContext,
        hostname: str,
        timeout: float,
        *,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        body_data: dict[str, Any] | None = None,
        is_json: bool = False,
    ) -> tuple[httpx.Response | None, float]:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("SQL injection detection was cancelled.")
        if not context.request_limiter.acquire(hostname, timeout=timeout):
            return None, 0.0
        start = self._clock()
        try:
            if method == "GET":
                resp = client.get(url, headers=headers, follow_redirects=False)
            elif is_json:
                resp = client.request(
                    method, url, json=body_data, headers=headers, follow_redirects=False
                )
            else:
                resp = client.request(
                    method, url, data=body_data, headers=headers, follow_redirects=False
                )
            elapsed = max(0.0, self._clock() - start)
            return resp, elapsed
        except httpx.HTTPError:
            return None, 0.0
        finally:
            context.request_limiter.release(hostname)

    def _analyze_parameter(
        self,
        *,
        client: httpx.Client,
        context: AgentExecutionContext,
        hostname: str,
        path: str,
        method: str,
        base_url: str,
        param_name: str,
        param_value: str,
        base_body_data: dict[str, Any] | None,
        is_json: bool,
        auth_headers: dict[str, str] | None,
        baseline_status: int,
        baseline_body: str,
        baseline_len: int,
        baseline_stable: bool,
        baseline_max_latency: float,
        per_request_timeout: float,
        seen_findings: set[tuple[str, str, str]],
        findings: list[ScanFinding],
    ) -> None:
        def send_variant(val: str) -> tuple[str, httpx.Response | None, float]:
            if method == "GET":
                target_url = _replace_query_param(base_url, param_name, val)
                resp, elapsed = self._timed_request(
                    client,
                    context,
                    hostname,
                    per_request_timeout,
                    method="GET",
                    url=target_url,
                    headers=auth_headers,
                )
                return target_url, resp, elapsed
            variant_data = {**(base_body_data or {}), param_name: val}
            resp, elapsed = self._timed_request(
                client,
                context,
                hostname,
                per_request_timeout,
                method=method,
                url=base_url,
                headers=auth_headers,
                body_data=variant_data,
                is_json=is_json,
            )
            return base_url, resp, elapsed

        # 1. Error-based & unusual server behavior checks with repeatability verification
        confirmed_sqli = False
        for probe in _SYNTAX_PROBES:
            probe_url, p_resp, _ = send_variant(f"{param_value}{probe}" if param_value else probe)
            if p_resp is None:
                continue
            p_body = p_resp.text or ""
            matched_error = _match_db_error(p_body, baseline_body)
            if matched_error is not None:
                # Repeatability validation
                _, v_resp, _ = send_variant(f"{param_value}{probe}" if param_value else probe)
                if v_resp is not None and _match_db_error(v_resp.text or "", baseline_body) == matched_error:
                    key = (path, param_name, "error_based")
                    if key not in seen_findings:
                        seen_findings.add(key)
                        raw_req, raw_resp = format_http_exchange(v_resp)
                        findings.append(
                            ScanFinding(
                                title=f"SQL Injection (error-based) in {method} parameter '{param_name}'",
                                severity="high",
                                description=(
                                    f"Injecting SQL syntax payload '{probe}' into {method} parameter '{param_name}' "
                                    f"reproducibly triggered a {matched_error} not present in the baseline."
                                ),
                                evidence={
                                    "url": probe_url,
                                    "method": method,
                                    "parameter": param_name,
                                    "detection_type": "error_based",
                                    "payload": probe,
                                    "matched_error": matched_error,
                                    "baseline_status": baseline_status,
                                    "http_status": v_resp.status_code,
                                    "confidence": "high",
                                    "http_request": raw_req,
                                    "http_response": raw_resp,
                                    "reproduction_steps": [
                                        f"Send a baseline {method} request to {base_url} (HTTP {baseline_status}).",
                                        f"Send {method} request to {probe_url} with '{param_name}' containing {probe!r}.",
                                        f"Observe reproducible {matched_error} in HTTP {v_resp.status_code} response.",
                                    ],
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                },
                                remediation=(
                                    "Use parameterized queries / prepared statements for all database access "
                                    "and suppress raw database error details in HTTP responses."
                                ),
                            )
                        )
                        confirmed_sqli = True
                        break

            # Unusual 5xx behavior when baseline & benign control return 2xx
            if (
                not confirmed_sqli
                and baseline_status < 500
                and p_resp.status_code >= 500
            ):
                _, ctrl_resp, _ = send_variant("penturion_ctrl_123")
                _, v_resp, _ = send_variant(f"{param_value}{probe}" if param_value else probe)
                if (
                    ctrl_resp is not None
                    and ctrl_resp.status_code < 500
                    and v_resp is not None
                    and v_resp.status_code >= 500
                ):
                    key = (path, param_name, "unusual_5xx")
                    if key not in seen_findings:
                        seen_findings.add(key)
                        raw_req, raw_resp = format_http_exchange(v_resp)
                        findings.append(
                            ScanFinding(
                                title=f"Potential SQL Injection (unexpected server error) in {method} '{param_name}'",
                                severity="medium",
                                description=(
                                    f"SQL syntax probe '{probe}' on {method} parameter '{param_name}' reproducibly "
                                    f"triggered HTTP {v_resp.status_code} while baseline and benign control returned <500."
                                ),
                                evidence={
                                    "url": probe_url,
                                    "method": method,
                                    "parameter": param_name,
                                    "detection_type": "unusual_behavior",
                                    "payload": probe,
                                    "baseline_status": baseline_status,
                                    "control_status": ctrl_resp.status_code,
                                    "http_status": v_resp.status_code,
                                    "confidence": "medium",
                                    "http_request": raw_req,
                                    "http_response": raw_resp,
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
                                },
                                remediation=(
                                    "Inspect server-side query handling for '{param_name}' and ensure all "
                                    "inputs are bound via prepared statements."
                                ),
                            )
                        )
                        confirmed_sqli = True
                        break

        if confirmed_sqli:
            return

        # 2. Controlled Boolean-condition comparison (requires stable 200 baseline)
        if baseline_status == 200 and baseline_stable and param_value:
            is_numeric = str(param_value).isdigit()
            true_payload = f"{param_value} AND 1=1" if is_numeric else f"{param_value}' AND '1'='1"
            false_payload = f"{param_value} AND 1=2" if is_numeric else f"{param_value}' AND '1'='2"

            t_url, t1, _ = send_variant(true_payload)
            f_url, f1, _ = send_variant(false_payload)
            if (
                t1 is not None
                and f1 is not None
                and _is_close_response(t1, baseline_status, baseline_len)
                and _is_divergent_response(f1, t1)
            ):
                # Repeatability validation
                _, t2, _ = send_variant(true_payload)
                _, f2, _ = send_variant(false_payload)
                if (
                    t2 is not None
                    and f2 is not None
                    and _is_close_response(t2, baseline_status, baseline_len)
                    and _is_divergent_response(f2, t2)
                ):
                    key = (path, param_name, "boolean_blind")
                    if key not in seen_findings:
                        seen_findings.add(key)
                        raw_req, raw_resp = format_http_exchange(f2)
                        findings.append(
                            ScanFinding(
                                title=f"SQL Injection (boolean-based blind) in {method} parameter '{param_name}'",
                                severity="high",
                                description=(
                                    f"Parameter '{param_name}' reproducibly returned a baseline-matching response for "
                                    "a TRUE SQL condition and a divergent response for a FALSE SQL condition."
                                ),
                                evidence={
                                    "url": t_url,
                                    "false_url": f_url,
                                    "method": method,
                                    "parameter": param_name,
                                    "detection_type": "boolean_blind",
                                    "true_payload": true_payload,
                                    "false_payload": false_payload,
                                    "baseline_length": baseline_len,
                                    "true_status": t2.status_code,
                                    "true_length": len(t2.text or ""),
                                    "false_status": f2.status_code,
                                    "false_length": len(f2.text or ""),
                                    "confidence": "high",
                                    "http_request": raw_req,
                                    "http_response": raw_resp,
                                    "reproduction_steps": [
                                        f"Send baseline {method} request (HTTP {baseline_status}, length {baseline_len}).",
                                        f"Send TRUE condition ({true_payload!r}) and observe matching response (length {len(t2.text or '')}).",
                                        f"Send FALSE condition ({false_payload!r}) and observe divergent response (HTTP {f2.status_code}, length {len(f2.text or '')}).",
                                    ],
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                },
                                remediation=(
                                    "Use parameterized queries / prepared statements for all SQL inputs."
                                ),
                            )
                        )
                        return

        # 3. Safe response-time anomaly analysis with control + repeatability verification
        delay = self._time_delay_seconds
        delay_int = int(delay) if delay >= 1 else delay
        time_threshold = baseline_max_latency + max(0.35, delay * 0.75)

        if str(param_value).isdigit():
            time_probes = (
                f"{param_value} AND SLEEP({delay_int})",
                f"{param_value}; SELECT pg_sleep({delay_int})--",
            )
        else:
            base_v = param_value or "1"
            time_probes = (
                f"{base_v}' AND SLEEP({delay_int})-- ",
                f"{base_v}'; SELECT pg_sleep({delay_int})-- ",
            )

        for t_probe in time_probes:
            probe_url, p1, lat1 = send_variant(t_probe)
            if p1 is None or lat1 < time_threshold:
                continue

            # Control request must stay fast; second delay probe must also exceed threshold
            _, ctrl_resp, ctrl_lat = send_variant(param_value or "1")
            if ctrl_resp is None or ctrl_lat >= time_threshold:
                continue

            _, p2, lat2 = send_variant(t_probe)
            if p2 is not None and lat2 >= time_threshold:
                key = (path, param_name, "time_based")
                if key not in seen_findings:
                    seen_findings.add(key)
                    raw_req, raw_resp = format_http_exchange(p2)
                    findings.append(
                        ScanFinding(
                            title=f"SQL Injection (time-based blind) in {method} parameter '{param_name}'",
                            severity="high",
                            description=(
                                f"Injecting a {delay_int}s SQL delay payload into {method} parameter '{param_name}' "
                                f"reproducibly delayed the response ({lat1:.2f}s, {lat2:.2f}s) compared to "
                                f"baseline ({baseline_max_latency:.2f}s) and control ({ctrl_lat:.2f}s)."
                            ),
                            evidence={
                                "url": probe_url,
                                "method": method,
                                "parameter": param_name,
                                "detection_type": "time_based",
                                "payload": t_probe,
                                "delay_seconds": delay_int,
                                "baseline_max_latency_s": round(baseline_max_latency, 3),
                                "control_latency_s": round(ctrl_lat, 3),
                                "probe_latencies_s": [round(lat1, 3), round(lat2, 3)],
                                "http_status": p2.status_code,
                                "confidence": "medium",
                                "http_request": raw_req,
                                "http_response": raw_resp,
                                "reproduction_steps": [
                                    f"Measure baseline {method} latency to {base_url} (<= {baseline_max_latency:.2f}s).",
                                    f"Send {method} request with time-delay payload {t_probe!r} and observe >= {time_threshold:.2f}s delay.",
                                    "Verify benign control request returns promptly while repeated delay probe reproduces the delay.",
                                ],
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            },
                            remediation=(
                                "Use parameterized queries / prepared statements and enforce strict input validation."
                            ),
                        )
                    )
                break

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("SQL injection detection was cancelled.")

        try:
            get_targets = self._collect_get_targets(context)
            post_targets = self._collect_post_targets(context)
            if not get_targets and not post_targets:
                return AgentResult(agent_id=self.agent_id, success=True)

            raw_auth = context.metadata.get("auth_headers")
            auth_headers: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_auth.items()}
                if isinstance(raw_auth, dict) and raw_auth
                else None
            )

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(15.0, float(context.timeout_seconds))
            factory = self._client_factory or (
                lambda timeout: create_pinned_client(timeout=timeout)
            )

            findings: list[ScanFinding] = []
            seen_findings: set[tuple[str, str, str]] = set()
            sqlmap_confirmed_params: set[tuple[str, str, str]] = set()

            # 0. SQLMap CLI pass (when enabled and available)
            sqlmap_available = bool(resolve_tool_binary("sqlmap") or self._sqlmap_runner)
            if self._enable_external_tool and (self._sqlmap_runner is not None or self._client_factory is None):
                rate_limit = int(context.metadata.get("requests_per_second") or 15)
                http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
                delay_s = max(0.0, 1.0 / max(1, rate_limit))

                for base_url in get_targets:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("SQL injection detection was cancelled.")
                    out = self._run_sqlmap(
                        url=base_url,
                        method="GET",
                        post_data=None,
                        auth_headers=auth_headers,
                        timeout_seconds=float(context.timeout_seconds),
                        http_timeout=http_timeout,
                        delay_seconds=delay_s,
                    )
                    if out:
                        for f in parse_sqlmap_output(out, base_url, "GET", context):
                            findings.append(f)
                            sqlmap_confirmed_params.add(
                                (urlsplit(base_url).path, str(f.evidence.get("parameter", "")), "GET")
                            )

                for method, form_url, base_data, is_json in post_targets:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("SQL injection detection was cancelled.")
                    if method != "POST" or is_json:
                        continue
                    encoded_data = urlencode({k: str(v) for k, v in base_data.items()})
                    out = self._run_sqlmap(
                        url=form_url,
                        method="POST",
                        post_data=encoded_data,
                        auth_headers=auth_headers,
                        timeout_seconds=float(context.timeout_seconds),
                        http_timeout=http_timeout,
                        delay_seconds=delay_s,
                    )
                    if out:
                        for f in parse_sqlmap_output(out, form_url, "POST", context):
                            findings.append(f)
                            sqlmap_confirmed_params.add(
                                (urlsplit(form_url).path, str(f.evidence.get("parameter", "")), "POST")
                            )

            client = factory(per_request_timeout)

            try:
                # 1. GET query parameter analysis
                for base_url in get_targets:
                    if time.monotonic() >= deadline:
                        break
                    parsed = urlsplit(base_url)
                    hostname = parsed.hostname or ""
                    params = parse_qsl(parsed.query, keep_blank_values=True)[: self._max_params_per_url]
                    if not params:
                        continue

                    b1, lat1 = self._timed_request(
                        client, context, hostname, per_request_timeout,
                        method="GET", url=base_url, headers=auth_headers,
                    )
                    b2, lat2 = self._timed_request(
                        client, context, hostname, per_request_timeout,
                        method="GET", url=base_url, headers=auth_headers,
                    )
                    if b1 is None or b2 is None:
                        continue

                    baseline_body = b1.text or ""
                    baseline_len = len(baseline_body)
                    baseline_stable = _is_close_response(b2, b1.status_code, baseline_len)
                    baseline_max_lat = max(lat1, lat2)

                    for param_name, param_value in params:
                        if time.monotonic() >= deadline:
                            break
                        if (parsed.path, param_name, "GET") in sqlmap_confirmed_params:
                            continue
                        self._analyze_parameter(
                            client=client,
                            context=context,
                            hostname=hostname,
                            path=parsed.path,
                            method="GET",
                            base_url=base_url,
                            param_name=param_name,
                            param_value=param_value,
                            base_body_data=None,
                            is_json=False,
                            auth_headers=auth_headers,
                            baseline_status=b1.status_code,
                            baseline_body=baseline_body,
                            baseline_len=baseline_len,
                            baseline_stable=baseline_stable,
                            baseline_max_latency=baseline_max_lat,
                            per_request_timeout=per_request_timeout,
                            seen_findings=seen_findings,
                            findings=findings,
                        )

                # 2. POST / PUT / PATCH form and JSON body parameter analysis
                for method, form_url, base_data, is_json in post_targets:
                    if time.monotonic() >= deadline:
                        break
                    parsed = urlsplit(form_url)
                    hostname = parsed.hostname or ""

                    b1, lat1 = self._timed_request(
                        client, context, hostname, per_request_timeout,
                        method=method, url=form_url, headers=auth_headers,
                        body_data=base_data, is_json=is_json,
                    )
                    b2, lat2 = self._timed_request(
                        client, context, hostname, per_request_timeout,
                        method=method, url=form_url, headers=auth_headers,
                        body_data=base_data, is_json=is_json,
                    )
                    if b1 is None or b2 is None:
                        continue

                    baseline_body = b1.text or ""
                    baseline_len = len(baseline_body)
                    baseline_stable = _is_close_response(b2, b1.status_code, baseline_len)
                    baseline_max_lat = max(lat1, lat2)

                    for param_name, param_value in base_data.items():
                        if time.monotonic() >= deadline:
                            break
                        if (parsed.path, param_name, method) in sqlmap_confirmed_params:
                            continue
                        self._analyze_parameter(
                            client=client,
                            context=context,
                            hostname=hostname,
                            path=parsed.path,
                            method=method,
                            base_url=form_url,
                            param_name=param_name,
                            param_value=str(param_value),
                            base_body_data=base_data,
                            is_json=is_json,
                            auth_headers=auth_headers,
                            baseline_status=b1.status_code,
                            baseline_body=baseline_body,
                            baseline_len=baseline_len,
                            baseline_stable=baseline_stable,
                            baseline_max_latency=baseline_max_lat,
                            per_request_timeout=per_request_timeout,
                            seen_findings=seen_findings,
                            findings=findings,
                        )
            finally:
                client.close()

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(findings),
                metadata={
                    "external_tool": "sqlmap",
                    "external_tool_available": sqlmap_available,
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"SQL injection detection failed: {exc}",
            )
