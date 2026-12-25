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

_DB_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("MySQL syntax error", re.compile(r"You have an error in your SQL syntax|Warning:\s*mysql_fetch_", re.IGNORECASE)),
    ("SQLSTATE error", re.compile(r"SQLSTATE\[[0-9A-Z]+\]", re.IGNORECASE)),
    ("PostgreSQL error", re.compile(r"pg_query\(\)|PostgreSQL.*ERROR", re.IGNORECASE)),
    ("Oracle ORA error", re.compile(r"\bORA-\d{5}\b")),
    ("SQLite error", re.compile(r"SQLite3::|unrecognized token:|near \".*\": syntax error", re.IGNORECASE)),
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

    def _run_nuclei_dast(
        self,
        urls: list[str],
        timeout_seconds: float,
        rate_limit: int,
        http_timeout: int,
    ) -> list[str] | None:
        if self._nuclei_dast_runner is not None:
            return self._nuclei_dast_runner(urls, timeout_seconds, rate_limit, http_timeout)
        if os.getenv("PENTURION_DISABLE_EXTERNAL_TOOLS") == "1":
            return None
        nuclei_bin = shutil.which("nuclei")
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
            if not urls:
                return AgentResult(agent_id=self.agent_id, success=True)

            findings: list[ScanFinding] = []
            seen_findings: set[tuple[str, str, str]] = set()

            # 1. Optional Nuclei DAST pass when available
            if self._enable_external_tool and self._client_factory is None:
                rate_limit = int(context.metadata.get("requests_per_second") or 15)
                http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
                nuclei_lines = self._run_nuclei_dast(
                    urls,
                    float(context.timeout_seconds),
                    rate_limit,
                    http_timeout,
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
                        baseline_resp = client.get(base_url, follow_redirects=False)
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

                    baseline_body = baseline_resp.text or ""

                    for param_name, _ in params:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled("Active parameter analysis was cancelled.")
                        if time.monotonic() >= deadline:
                            break

                        # A) Open Redirect check on redirect-style parameters
                        if param_name.lower() in _REDIRECT_PARAM_NAMES:
                            redir_url = _replace_query_param(base_url, param_name, _REDIRECT_CANARY_URL)
                            if context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                                try:
                                    r_resp = client.get(redir_url, follow_redirects=False)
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
                                x_resp = client.get(refl_url, follow_redirects=False)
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
                                s_resp = client.get(sqli_url, follow_redirects=False)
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
