"""A19 XSS Detection Agent (Reflected, Stored, DOM-based + Isolated Browser Validation)."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from app.findings.cvss import calculate_cvss31_base_score
from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import collect_target_urls, format_http_exchange
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.parameter_discovery import collect_normalized_parameters
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.tool_runner import resolve_python_script_tool, resolve_tool_binary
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

_TOKEN = "penturionxss94"
_PROBE_PAYLOAD = f'{_TOKEN}<>"\''
_HTML_CTYPES = ("text/html", "application/xhtml+xml")

_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_ATTR_DOUBLE_RE = re.compile(rf'=\s*"[^"]*{re.escape(_TOKEN)}[^"]*"', re.IGNORECASE)
_ATTR_SINGLE_RE = re.compile(rf"=\s*'[^']*{re.escape(_TOKEN)}[^']*'", re.IGNORECASE)
_TAG_OPEN_ATTR_RE = re.compile(rf'<[a-zA-Z][^>]*\b[a-zA-Z0-9_-]+\s*=\s*(["\'])([^"\']*{re.escape(_TOKEN)}[^"\']*)\1', re.IGNORECASE)

_DOM_SOURCE_RE = re.compile(
    r"(?:location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name|URLSearchParams)",
    re.IGNORECASE,
)
_DOM_SINK_RE = re.compile(
    r"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|\beval\s*\(|\bFunction\s*\()",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class BrowserVerificationResult:
    """Result from isolated headless browser XSS execution verification."""

    executed: bool
    detail: str
    url: str


class BrowserValidator(Protocol):
    """Protocol for isolated browser-based XSS execution verification."""

    def verify_xss(
        self,
        *,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> BrowserVerificationResult | None:
        ...


class PlaywrightBrowserValidator:
    """Optional isolated Playwright browser validator; returns None if Playwright is unavailable."""

    def verify_xss(
        self,
        *,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> BrowserVerificationResult | None:
        if method.upper() != "GET":
            return None
        try:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
        except ImportError:
            return None

        target_host = (urlsplit(url).hostname or "").lower()
        marker = f"penturion_exec_{_TOKEN}"
        probe_url = url
        if _TOKEN in probe_url:
            probe_url = probe_url.replace(
                _PROBE_PAYLOAD,
                f"<img src=x onerror=\"window.__penturion_xss='{marker}'\">",
            )

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(
                    extra_http_headers=headers or {},
                    ignore_https_errors=False,
                )
                page = context.new_page()

                def _route_guard(route):
                    req_host = (urlsplit(route.request.url).hostname or "").lower()
                    if req_host == target_host:
                        route.continue_()
                    else:
                        route.abort()

                page.route("**/*", _route_guard)
                dialog_fired = False

                def _on_dialog(dialog):
                    nonlocal dialog_fired
                    dialog_fired = True
                    dialog.dismiss()

                page.on("dialog", _on_dialog)
                page.goto(probe_url, wait_until="domcontentloaded", timeout=int(timeout_seconds * 1000))
                executed = dialog_fired or bool(
                    page.evaluate(f"() => window.__penturion_xss === '{marker}'")
                )
                context.close()
                browser.close()
                return BrowserVerificationResult(
                    executed=executed,
                    detail="JavaScript execution confirmed in isolated Chromium context." if executed else "No script execution observed.",
                    url=probe_url,
                )
        except Exception:
            return None


def _replace_query_param(url: str, key: str, new_value: str) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = [(k, new_value if k == key else v) for k, v in pairs]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))


def _is_html_response(resp: httpx.Response) -> bool:
    ctype = resp.headers.get("content-type", "").lower()
    return any(ct in ctype for ct in _HTML_CTYPES)


def _analyze_reflection_contexts(html: str) -> list[dict[str, str]]:
    """Classify unsafe reflection contexts while filtering out harmless HTML-encoded reflections."""
    if _TOKEN not in html:
        return []

    findings: list[dict[str, str]] = []

    # 1. JavaScript execution context inside <script>...</script>
    for match in _SCRIPT_BLOCK_RE.finditer(html):
        script_body = match.group(1)
        if _TOKEN not in script_body:
            continue
        idx = script_body.find(_TOKEN)
        window = script_body[max(0, idx - 40) : idx + len(_TOKEN) + 30]
        if f"{_TOKEN}' " in window or f"{_TOKEN}'" in window or f'{_TOKEN}"' in window or f"{_TOKEN}<" in window:
            findings.append(
                {
                    "context": "javascript",
                    "detail": "Input reflected inside a <script> block with unescaped quote/tag delimiters.",
                    "excerpt": window.strip()[:160],
                }
            )

    # 2. HTML attribute breakout context
    for match in _TAG_OPEN_ATTR_RE.finditer(html):
        quote_char = match.group(1)
        attr_val = match.group(2)
        if f"{_TOKEN}<>" in attr_val or f"{_TOKEN}<>{quote_char}" in attr_val or (quote_char in attr_val.split(_TOKEN, 1)[1]):
            findings.append(
                {
                    "context": "attribute",
                    "detail": f"Input reflected inside an HTML attribute ({quote_char}...{quote_char}) with unescaped quote breakout.",
                    "excerpt": match.group(0)[:160],
                }
            )

    # Also check broken-out attribute where unescaped quote closed the attribute right after token
    if not any(f["context"] == "attribute" for f in findings):
        for pat, qname in ((_ATTR_DOUBLE_RE, '"'), (_ATTR_SINGLE_RE, "'")):
            m = pat.search(html)
            if m:
                matched_str = m.group(0)
                after = html[m.end() : m.end() + 20]
                if (
                    f"{_TOKEN}<" in matched_str
                    or matched_str.endswith(f"{_TOKEN}{qname}")
                ):
                    findings.append(
                        {
                            "context": "attribute",
                            "detail": f"Input broke out of an HTML attribute using unescaped {qname} delimiter.",
                            "excerpt": (matched_str + after)[:160],
                        }
                    )

    # 3. HTML body context (outside <script> blocks, unescaped '<' or '<>')
    html_without_scripts = _SCRIPT_BLOCK_RE.sub("", html)
    # Strip complete HTML tags that already matched attribute context to inspect body text
    idx = html_without_scripts.find(_TOKEN)
    if idx != -1:
        snippet = html_without_scripts[idx : idx + len(_TOKEN) + 12]
        if f"{_TOKEN}<>" in snippet or f"{_TOKEN}<" in snippet:
            # Make sure it wasn't only inside a tag's attribute
            before = html_without_scripts[max(0, idx - 120) : idx]
            last_open = before.rfind("<")
            last_close = before.rfind(">")
            in_open_tag = last_open > last_close
            if not in_open_tag:
                findings.append(
                    {
                        "context": "html_body",
                        "detail": "Input reflected unencoded in HTML body with raw '<' / '>' tag characters.",
                        "excerpt": html_without_scripts[max(0, idx - 30) : idx + 60].strip()[:160],
                    }
                )
            elif not any(f["context"] == "attribute" for f in findings):
                findings.append(
                    {
                        "context": "attribute",
                        "detail": "Input reflected inside an HTML tag with unescaped '<' / '>' or quote characters.",
                        "excerpt": html_without_scripts[max(0, idx - 30) : idx + 60].strip()[:160],
                    }
                )

    return findings


def _detect_dom_xss_sinks(html: str) -> list[dict[str, str]]:
    """Identify potential DOM-based XSS source-to-sink patterns inside script blocks."""
    hits: list[dict[str, str]] = []
    for match in _SCRIPT_BLOCK_RE.finditer(html):
        script = match.group(1)
        src_m = _DOM_SOURCE_RE.search(script)
        sink_m = _DOM_SINK_RE.search(script)
        if src_m and sink_m:
            hits.append(
                {
                    "source": src_m.group(0),
                    "sink": sink_m.group(0).strip(),
                    "excerpt": script.strip()[:180],
                }
            )
    return hits


_ANSI_ESCAPE_RE = re.compile(r"\x1B\[[0-?]*[ -/]*[@-~]")
_XSSTRIKE_PARAM_RE = re.compile(r"Testing parameter:\s*([^\s]+)", re.IGNORECASE)
_XSSTRIKE_PAYLOAD_RE = re.compile(r"Payload:\s*(.+)$", re.IGNORECASE)
_XSSTRIKE_EFF_RE = re.compile(r"Efficiency:\s*(\d+)", re.IGNORECASE)
_XSSTRIKE_CONF_RE = re.compile(r"Confidence:\s*(\d+)", re.IGNORECASE)
_XSSTRIKE_DOM_RE = re.compile(r"Potentially vulnerable objects found", re.IGNORECASE)


def parse_xsstrike_output(
    stdout: str,
    target_url: str,
    method: str,
    context: AgentExecutionContext,
) -> list[ScanFinding]:
    """Parse XSStrike v3.1.5 CLI output into Penturion ScanFindings."""
    try:
        validate_target_in_scope(target_url, context.authorized_value, context.target_type)
    except ScopeValidationError:
        return []

    clean_text = _ANSI_ESCAPE_RE.sub("", stdout or "")
    parsed_url = urlsplit(target_url)
    host = parsed_url.netloc
    path = parsed_url.path or "/"
    if parsed_url.query:
        path = f"{path}?{parsed_url.query}"

    findings: list[ScanFinding] = []
    seen_params: set[tuple[str, str, str]] = set()
    current_param = "input"
    pending_payload: str | None = None
    pending_eff: int | None = None

    def _emit_payload(payload: str, eff: int | None, conf: int | None) -> None:
        dedup = (parsed_url.path, current_param, method.upper())
        if dedup in seen_params:
            return
        seen_params.add(dedup)
        confidence_label = "high" if (conf or 0) >= 8 or (eff or 0) >= 95 else "medium"
        findings.append(
            ScanFinding(
                title=f"Reflected XSS detected by XSStrike in {method.upper()} '{current_param}'",
                severity="high" if confidence_label == "high" else "medium",
                description=(
                    f"XSStrike identified an injectable XSS payload in {method.upper()} parameter "
                    f"'{current_param}' (efficiency={eff if eff is not None else 'N/A'}%, "
                    f"confidence={conf if conf is not None else 'N/A'})."
                ),
                evidence={
                    "url": target_url,
                    "method": method.upper(),
                    "parameter": current_param,
                    "xss_type": "reflected",
                    "execution_context": "html_or_dom",
                    "payload": payload,
                    "xsstrike_efficiency": eff,
                    "xsstrike_confidence": conf,
                    "confidence": confidence_label,
                    "detection_tool": "xsstrike",
                    "http_request": f"{method.upper()} {path} HTTP/1.1\nHost: {host}\n\nPayload: {payload}",
                    "http_response": f"XSStrike verified reflection (efficiency={eff}, confidence={conf})",
                    "reproduction_steps": [
                        f"Send {method.upper()} request to {target_url} with parameter '{current_param}'.",
                        f"Inject XSStrike payload: {payload}",
                        "Verify unescaped script execution context in the HTML response.",
                    ],
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                },
                remediation=(
                    "Apply context-aware output encoding and enforce a strict Content-Security-Policy."
                ),
            )
        )

    for raw_line in clean_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        pm = _XSSTRIKE_PARAM_RE.search(line)
        if pm:
            if pending_payload is not None:
                _emit_payload(pending_payload, pending_eff, None)
                pending_payload = None
                pending_eff = None
            current_param = pm.group(1).strip()
            continue

        plm = _XSSTRIKE_PAYLOAD_RE.search(line)
        if plm:
            if pending_payload is not None:
                _emit_payload(pending_payload, pending_eff, None)
            pending_payload = plm.group(1).strip()
            pending_eff = None
            continue

        em = _XSSTRIKE_EFF_RE.search(line)
        if em and pending_payload is not None:
            pending_eff = int(em.group(1))
            continue

        cm = _XSSTRIKE_CONF_RE.search(line)
        if cm and pending_payload is not None:
            _emit_payload(pending_payload, pending_eff, int(cm.group(1)))
            pending_payload = None
            pending_eff = None
            continue

        if _XSSTRIKE_DOM_RE.search(line):
            dedup = (parsed_url.path, "dom", "DOM")
            if dedup not in seen_params:
                seen_params.add(dedup)
                findings.append(
                    ScanFinding(
                        title="DOM-based XSS objects detected by XSStrike",
                        severity="medium",
                        description=f"XSStrike flagged potentially vulnerable DOM sources/sinks on {target_url}.",
                        evidence={
                            "url": target_url,
                            "method": "GET",
                            "xss_type": "dom",
                            "confidence": "medium",
                            "detection_tool": "xsstrike",
                            "http_request": f"GET {path} HTTP/1.1\nHost: {host}",
                            "http_response": line,
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                        },
                        remediation="Replace unsafe DOM sinks with textContent or sanitize input with DOMPurify.",
                    )
                )

    if pending_payload is not None:
        _emit_payload(pending_payload, pending_eff, None)

    return findings


class XSSDetectionAgent:
    """Detect Reflected, Stored, and DOM-based XSS with XSStrike, context & browser verification."""

    agent_id = "A19"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        browser_validator: BrowserValidator | None = None,
        enable_browser_validation: bool = True,
        enable_external_tool: bool = True,
        xsstrike_runner: Callable[[str, str, str | None, bool, dict[str, str] | None, float], str | None] | None = None,
        max_endpoints: int = 30,
        max_params_per_url: int = 6,
    ) -> None:
        self._client_factory = client_factory
        self._browser_validator = browser_validator or (
            PlaywrightBrowserValidator() if enable_browser_validation else None
        )
        self._enable_external_tool = enable_external_tool
        self._xsstrike_runner = xsstrike_runner
        self._max_endpoints = max_endpoints
        self._max_params_per_url = max_params_per_url

    def _resolve_xsstrike(self) -> tuple[str, str] | None:
        resolved = resolve_python_script_tool("XSStrike/xsstrike.py")
        if resolved is not None:
            return resolved
        bin_path = resolve_tool_binary("xsstrike") or resolve_tool_binary("xsstrike.py")
        if bin_path:
            return ("python3", bin_path) if bin_path.endswith(".py") else (bin_path, "")
        return None

    def _run_xsstrike(
        self,
        *,
        url: str,
        method: str,
        post_data: str | None,
        is_json: bool,
        auth_headers: dict[str, str] | None,
        timeout_seconds: float,
        http_timeout: int,
        delay_seconds: float,
    ) -> str | None:
        if self._xsstrike_runner is not None:
            return self._xsstrike_runner(url, method, post_data, is_json, auth_headers, timeout_seconds)

        tool = self._resolve_xsstrike()
        if tool is None:
            return None

        python_exe, script_path = tool
        cmd = [python_exe, script_path] if script_path else [python_exe]
        cmd.extend(
            [
                "-u",
                url,
                "--skip",
                "--timeout",
                str(max(3, min(http_timeout, 20))),
                "-d",
                str(max(0, int(delay_seconds))),
                "--console-log-level",
                "INFO",
            ]
        )
        if method.upper() == "POST" and post_data:
            cmd.extend(["--data", post_data])
            if is_json:
                cmd.append("--json")
        if auth_headers:
            hdr_str = "\n".join(f"{k}: {v}" for k, v in auth_headers.items())
            cmd.extend(["--headers", hdr_str])

        logger.info("Running XSStrike (%s) against %s", method.upper(), urlsplit(url).path or "/")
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
            logger.warning("XSStrike timed out on %s", url)
            return None
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("XSStrike execution failed on %s: %s", url, exc)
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
    ) -> list[tuple[str, str, dict[str, Any], bool, str | None]]:
        grouped: dict[tuple[str, str], tuple[dict[str, Any], bool, str | None]] = {}
        for param in collect_normalized_parameters(
            context,
            max_endpoints=self._max_endpoints,
            max_params_per_url=self._max_params_per_url,
        ):
            if param.method not in {"POST", "PUT", "PATCH"}:
                continue
            key = (param.method, param.target_url)
            if key not in grouped:
                view_url = (
                    str(param.metadata["view_url"])
                    if isinstance(param.metadata.get("view_url"), str)
                    else None
                )
                grouped[key] = ({}, param.content_type == "application/json", view_url)
            defaults, _, _ = grouped[key]
            if len(defaults) < self._max_params_per_url:
                defaults[param.name] = param.value
        return [(m, u, d, j, v) for (m, u), (d, j, v) in grouped.items() if d]

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("XSS detection was cancelled.")

        try:
            get_targets = self._collect_get_targets(context)
            post_targets = self._collect_post_targets(context)
            page_urls = collect_target_urls(context)
            if not get_targets and not post_targets and not page_urls:
                return AgentResult(agent_id=self.agent_id, success=True)

            raw_auth = context.metadata.get("auth_headers")
            auth_headers: dict[str, str] | None = (
                {str(k): str(v) for k, v in raw_auth.items()}
                if isinstance(raw_auth, dict) and raw_auth
                else None
            )

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            factory = self._client_factory or (
                lambda timeout: create_pinned_client(timeout=timeout)
            )

            findings: list[ScanFinding] = []
            seen_findings: set[tuple[str, str, str]] = set()
            xsstrike_confirmed_params: set[tuple[str, str, str]] = set()
            xsstrike_available = bool(self._resolve_xsstrike() or self._xsstrike_runner)

            # 0. XSStrike pass (when enabled and available)
            if self._enable_external_tool and (self._xsstrike_runner is not None or self._client_factory is None):
                rate_limit = int(context.metadata.get("requests_per_second") or 15)
                http_timeout = int(context.metadata.get("http_timeout_seconds") or 10)
                delay_s = max(0.0, 1.0 / max(1, rate_limit))

                for base_url in get_targets:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("XSS detection was cancelled.")
                    out = self._run_xsstrike(
                        url=base_url,
                        method="GET",
                        post_data=None,
                        is_json=False,
                        auth_headers=auth_headers,
                        timeout_seconds=float(context.timeout_seconds),
                        http_timeout=http_timeout,
                        delay_seconds=delay_s,
                    )
                    if out:
                        for f in parse_xsstrike_output(out, base_url, "GET", context):
                            findings.append(f)
                            xsstrike_confirmed_params.add(
                                (urlsplit(base_url).path, str(f.evidence.get("parameter", "")), "GET")
                            )

                for method, form_url, base_data, is_json, _ in post_targets:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("XSS detection was cancelled.")
                    if method != "POST":
                        continue
                    post_str = (
                        json.dumps(base_data)
                        if is_json
                        else urlencode({k: str(v) for k, v in base_data.items()})
                    )
                    out = self._run_xsstrike(
                        url=form_url,
                        method="POST",
                        post_data=post_str,
                        is_json=is_json,
                        auth_headers=auth_headers,
                        timeout_seconds=float(context.timeout_seconds),
                        http_timeout=http_timeout,
                        delay_seconds=delay_s,
                    )
                    if out:
                        for f in parse_xsstrike_output(out, form_url, "POST", context):
                            findings.append(f)
                            xsstrike_confirmed_params.add(
                                (urlsplit(form_url).path, str(f.evidence.get("parameter", "")), "POST")
                            )

            client = factory(per_request_timeout)

            try:
                # 1. Reflected XSS across GET query parameters
                for base_url in get_targets:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("XSS detection was cancelled.")
                    if time.monotonic() >= deadline:
                        break
                    parsed = urlsplit(base_url)
                    hostname = parsed.hostname or ""
                    params = parse_qsl(parsed.query, keep_blank_values=True)[: self._max_params_per_url]
                    if not params:
                        continue

                    if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                        continue
                    try:
                        baseline_resp = client.get(base_url, headers=auth_headers, follow_redirects=False)
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

                    baseline_body = baseline_resp.text or ""
                    if _TOKEN in baseline_body:
                        continue

                    for param_name, _ in params:
                        if time.monotonic() >= deadline:
                            break
                        if (parsed.path, param_name, "GET") in xsstrike_confirmed_params:
                            continue
                        probe_url = _replace_query_param(base_url, param_name, _PROBE_PAYLOAD)
                        if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            continue
                        try:
                            resp = client.get(probe_url, headers=auth_headers, follow_redirects=False)
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)

                        if not _is_html_response(resp):
                            continue

                        ctx_hits = _analyze_reflection_contexts(resp.text or "")
                        if not ctx_hits:
                            continue

                        browser_res = (
                            self._browser_validator.verify_xss(
                                url=probe_url,
                                method="GET",
                                headers=auth_headers,
                                timeout_seconds=per_request_timeout,
                            )
                            if self._browser_validator is not None
                            else None
                        )
                        browser_confirmed = bool(browser_res and browser_res.executed)

                        primary_ctx = ctx_hits[0]
                        ctx_name = primary_ctx["context"]
                        key = (parsed.path, param_name, f"reflected:{ctx_name}")
                        if key in seen_findings:
                            continue
                        seen_findings.add(key)

                        raw_req, raw_resp = format_http_exchange(resp)
                        findings.append(
                            ScanFinding(
                                title=f"Reflected XSS ({ctx_name} context) in '{param_name}'",
                                severity="high" if browser_confirmed or ctx_name in {"javascript", "attribute"} else "medium",
                                description=(
                                    f"User input in GET parameter '{param_name}' is reflected unescaped in "
                                    f"{ctx_name} context without adequate output encoding."
                                ),
                                evidence={
                                    "url": probe_url,
                                    "method": "GET",
                                    "parameter": param_name,
                                    "xss_type": "reflected",
                                    "execution_context": ctx_name,
                                    "contexts_detected": [h["context"] for h in ctx_hits],
                                    "payload": _PROBE_PAYLOAD,
                                    "excerpt": primary_ctx["excerpt"],
                                    "browser_verified": browser_confirmed,
                                    "http_status": resp.status_code,
                                    "confidence": "high",
                                    "http_request": raw_req,
                                    "http_response": raw_resp,
                                    "reproduction_steps": [
                                        f"Send GET request to {probe_url}.",
                                        f"Inspect HTML response for unencoded '{_PROBE_PAYLOAD}' in {ctx_name} context.",
                                    ],
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                },
                                remediation=(
                                    "Apply context-aware output encoding (HTML entity encoding for body/attributes, "
                                    "JSON serialization for script blocks) and enforce a strict Content-Security-Policy."
                                ),
                            )
                        )

                # 2. Reflected & Stored XSS across POST form / JSON endpoints
                for method, form_url, base_data, is_json, view_url in post_targets:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("XSS detection was cancelled.")
                    if time.monotonic() >= deadline:
                        break
                    parsed = urlsplit(form_url)
                    hostname = parsed.hostname or ""

                    for param_name in base_data:
                        if time.monotonic() >= deadline:
                            break
                        variant = {**base_data, param_name: _PROBE_PAYLOAD}
                        if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                            continue
                        try:
                            post_resp = client.request(
                                method,
                                form_url,
                                json=variant if is_json else None,
                                data=None if is_json else variant,
                                headers=auth_headers,
                                follow_redirects=False,
                            )
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)

                        if _is_html_response(post_resp):
                            ctx_hits = _analyze_reflection_contexts(post_resp.text or "")
                            if ctx_hits:
                                primary_ctx = ctx_hits[0]
                                key = (parsed.path, param_name, f"post_reflected:{primary_ctx['context']}")
                                if key not in seen_findings:
                                    seen_findings.add(key)
                                    raw_req, raw_resp = format_http_exchange(post_resp)
                                    findings.append(
                                        ScanFinding(
                                            title=f"Reflected XSS ({primary_ctx['context']} context) via {method} '{param_name}'",
                                            severity="high" if primary_ctx["context"] in {"javascript", "attribute"} else "medium",
                                            description=(
                                                f"User input in {method} parameter '{param_name}' is reflected unescaped "
                                                f"in {primary_ctx['context']} context."
                                            ),
                                            evidence={
                                                "url": form_url,
                                                "method": method,
                                                "parameter": param_name,
                                                "xss_type": "reflected",
                                                "execution_context": primary_ctx["context"],
                                                "payload": _PROBE_PAYLOAD,
                                                "excerpt": primary_ctx["excerpt"],
                                                "http_status": post_resp.status_code,
                                                "confidence": "high",
                                                "http_request": raw_req,
                                                "http_response": raw_resp,
                                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                            },
                                            remediation=(
                                                "Apply context-aware HTML/JS output encoding on all stored and reflected user inputs."
                                            ),
                                        )
                                    )

                        # Check for Stored XSS on view_url or GET on same endpoint
                        check_urls = [u for u in (view_url, form_url) if u]
                        for check_url in check_urls:
                            check_host = urlsplit(check_url).hostname or hostname
                            if not context.request_limiter.acquire(check_host, timeout=per_request_timeout):
                                continue
                            try:
                                view_resp = client.get(check_url, headers=auth_headers, follow_redirects=False)
                            except httpx.HTTPError:
                                continue
                            finally:
                                context.request_limiter.release(check_host)

                            if not _is_html_response(view_resp):
                                continue
                            stored_hits = _analyze_reflection_contexts(view_resp.text or "")
                            if stored_hits:
                                primary_ctx = stored_hits[0]
                                key = (urlsplit(check_url).path, param_name, "stored_xss")
                                if key not in seen_findings:
                                    seen_findings.add(key)
                                    raw_req, raw_resp = format_http_exchange(view_resp)
                                    findings.append(
                                        ScanFinding(
                                            title=f"Stored XSS ({primary_ctx['context']} context) via '{param_name}'",
                                            severity="high",
                                            description=(
                                                f"Payload submitted via {method} '{param_name}' to {form_url} persisted "
                                                f"and rendered unescaped in {check_url} ({primary_ctx['context']} context)."
                                            ),
                                            evidence={
                                                "url": check_url,
                                                "submission_url": form_url,
                                                "method": method,
                                                "parameter": param_name,
                                                "xss_type": "stored",
                                                "execution_context": primary_ctx["context"],
                                                "payload": _PROBE_PAYLOAD,
                                                "excerpt": primary_ctx["excerpt"],
                                                "http_status": view_resp.status_code,
                                                "confidence": "high",
                                                "http_request": raw_req,
                                                "http_response": raw_resp,
                                                "reproduction_steps": [
                                                    f"Submit payload {_PROBE_PAYLOAD!r} in '{param_name}' via {method} to {form_url}.",
                                                    f"Fetch {check_url} via GET and observe unescaped rendering in {primary_ctx['context']} context.",
                                                ],
                                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N",
                                            },
                                            remediation=(
                                                "Sanitize and contextually encode all persisted user content before rendering in HTML/JS."
                                            ),
                                        )
                                    )
                                break

                # 3. DOM-based XSS analysis on HTML pages (+ optional browser verification)
                endpoint_pages = [
                    a.value
                    for a in context.discovered_assets
                    if a.scope_status in (None, "in_scope")
                    and a.asset_type in {"endpoint", "url", "live_host", "directory"}
                    and str(a.metadata.get("method") or "GET").upper() == "GET"
                ]
                dom_candidates = list(dict.fromkeys([*page_urls, *endpoint_pages, *get_targets]))[: self._max_endpoints]
                for page_url in dom_candidates:
                    if context.cancel_event.is_set():
                        raise AgentExecutionCancelled("XSS detection was cancelled.")
                    if time.monotonic() >= deadline:
                        break
                    hostname = urlsplit(page_url).hostname or ""
                    if not context.request_limiter.acquire(hostname, timeout=per_request_timeout):
                        continue
                    try:
                        page_resp = client.get(page_url, headers=auth_headers, follow_redirects=False)
                    except httpx.HTTPError:
                        continue
                    finally:
                        context.request_limiter.release(hostname)

                    if not _is_html_response(page_resp):
                        continue
                    dom_hits = _detect_dom_xss_sinks(page_resp.text or "")
                    if not dom_hits:
                        continue

                    browser_res = (
                        self._browser_validator.verify_xss(
                            url=page_url,
                            method="GET",
                            headers=auth_headers,
                            timeout_seconds=per_request_timeout,
                        )
                        if self._browser_validator is not None
                        else None
                    )
                    browser_confirmed = bool(browser_res and browser_res.executed)

                    key = (urlsplit(page_url).path, dom_hits[0]["sink"], "dom_xss")
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)

                    raw_req, raw_resp = format_http_exchange(page_resp)
                    findings.append(
                        ScanFinding(
                            title=f"DOM-based XSS risk ({dom_hits[0]['source']} -> {dom_hits[0]['sink']})",
                            severity="high" if browser_confirmed else "medium",
                            description=(
                                f"Client-side script on {page_url} reads untrusted DOM source '{dom_hits[0]['source']}' "
                                f"and passes data to dangerous sink '{dom_hits[0]['sink']}'."
                            ),
                            evidence={
                                "url": page_url,
                                "xss_type": "dom",
                                "dom_source": dom_hits[0]["source"],
                                "dom_sink": dom_hits[0]["sink"],
                                "excerpt": dom_hits[0]["excerpt"],
                                "browser_verified": browser_confirmed,
                                "http_status": page_resp.status_code,
                                "confidence": "high" if browser_confirmed else "medium",
                                "http_request": raw_req,
                                "http_response": raw_resp,
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            },
                            remediation=(
                                "Replace dangerous DOM sinks (innerHTML, document.write, eval) with safe APIs "
                                "like textContent, or sanitize with DOMPurify before insertion."
                            ),
                        )
                    )
            finally:
                client.close()

            if not xsstrike_available:
                logger.info(
                    "XSStrike is not installed in the environment; running Penturion Python XSS engine."
                )

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                findings=tuple(
                    ScanFinding(
                        title=f.title,
                        severity=f.severity,
                        description=f.description,
                        evidence={
                            "finding_id": f"A19-{hashlib.sha256((f.title + '|' + str(f.evidence.get('url', '')) + '|' + str(f.evidence.get('parameter', ''))).encode()).hexdigest()[:10]}",
                            "vulnerability_name": f.title,
                            "target_url": f.evidence.get("url"),
                            "http_method": f.evidence.get("method", "GET"),
                            "category": "Cross-Site Scripting (XSS)",
                            "cvss_score": calculate_cvss31_base_score(
                                str(f.evidence.get("cvss_vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
                            ),
                            "detection_tool": (
                                str(f.evidence["detection_tool"])
                                if f.evidence.get("detection_tool")
                                else "penturion_xss+browser"
                                if f.evidence.get("browser_verified")
                                else "penturion_xss"
                            ),
                            "detection_technique": f.evidence.get("xss_type", "reflected"),
                            "validation_status": (
                                "confirmed"
                                if f.evidence.get("confidence") == "high"
                                else "suspected"
                            ),
                            **f.evidence,
                        },
                        remediation=f.remediation,
                    )
                    for f in findings
                ),
                metadata={
                    "external_tool": "xsstrike",
                    "external_tool_available": xsstrike_available,
                    **(
                        {}
                        if xsstrike_available
                        else {
                            "limitation": "XSStrike is not installed in the environment; executed Penturion Python XSS engine."
                        }
                    ),
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"XSS detection failed: {exc}",
            )
