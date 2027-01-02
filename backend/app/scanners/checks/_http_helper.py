"""Shared HTTP execution helpers for passive/low-impact check agents."""

from __future__ import annotations

import time
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

_SENSITIVE_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token"}


def normalize_url_with_port(raw_url: str) -> str:
    """Normalize HTTP(S) URLs to always include scheme, host, and explicit port."""
    parsed = urlsplit(raw_url.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return raw_url.strip()
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    netloc = f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def format_http_exchange(
    response: httpx.Response,
    *,
    max_body_chars: int = 800,
) -> tuple[str, str]:
    """Format a safe, redacted (http_request, http_response) transcript pair."""
    req = response.request
    parsed = urlsplit(str(req.url))
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_lines = [f"{req.method} {path} HTTP/1.1", f"Host: {parsed.netloc}"]
    for k, v in req.headers.items():
        if k.lower() == "host":
            continue
        val = "[REDACTED]" if k.lower() in _SENSITIVE_HEADERS else v
        req_lines.append(f"{k}: {val}")

    if req.content:
        try:
            req_body = req.content.decode("utf-8", errors="replace")[:400]
        except Exception:
            req_body = ""
        if req_body:
            req_lines.append("")
            req_lines.append(req_body)

    resp_lines = [f"HTTP/1.1 {response.status_code} {response.reason_phrase}".strip()]
    for k, v in list(response.headers.items())[:15]:
        val = "[REDACTED]" if k.lower() == "set-cookie" else v
        resp_lines.append(f"{k}: {val}")

    body_text = (response.text or "")[:max_body_chars].strip()
    if body_text:
        resp_lines.append("")
        resp_lines.append(body_text)

    return "\n".join(req_lines), "\n".join(resp_lines)

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import (
    ScopeValidationError,
    normalize_hostname,
    validate_target_in_scope,
)
from app.scanners.transport.pinned_http import create_pinned_client


def collect_target_urls(context: AgentExecutionContext) -> list[str]:
    """Collect unique, in-scope HTTP(S) URLs from context assets or target."""
    urls: list[str] = []
    seen: set[str] = set()

    def add_url(raw_url: str) -> None:
        try:
            validate_target_in_scope(
                raw_url,
                context.authorized_value,
                context.target_type,
            )
        except ScopeValidationError:
            return
        if raw_url not in seen:
            seen.add(raw_url)
            urls.append(raw_url)

    for asset in context.discovered_assets:
        if asset.scope_status not in (None, "in_scope"):
            continue
        if asset.asset_type in {"live_host", "url"}:
            add_url(asset.value)

    if not urls:
        if context.target_type == "url":
            add_url(context.target)
        elif context.target_type == "domain":
            try:
                host = normalize_hostname(context.target)
                add_url(f"https://{host}/")
            except ScopeValidationError:
                pass

    return urls


def request_urls(
    *,
    context: AgentExecutionContext,
    method: str = "GET",
    client_factory: Callable[[float], httpx.Client] | None = None,
    cancel_message: str = "Agent execution was cancelled.",
) -> list[tuple[str, httpx.Response]]:
    """Perform bounded, scope-validated HTTP requests across target URLs."""
    if context.cancel_event.is_set():
        raise AgentExecutionCancelled(cancel_message)

    urls = collect_target_urls(context)
    if not urls:
        return []

    deadline = time.monotonic() + context.timeout_seconds
    per_request_timeout = min(10.0, float(context.timeout_seconds))
    factory = client_factory or (
        lambda timeout: create_pinned_client(timeout=timeout)
    )

    raw_auth = context.metadata.get("auth_headers")
    auth_headers: dict[str, str] | None = (
        {str(k): str(v) for k, v in raw_auth.items()}
        if isinstance(raw_auth, dict) and raw_auth
        else None
    )

    responses: list[tuple[str, httpx.Response]] = []
    client = factory(per_request_timeout)
    try:
        for url in urls:
            if context.cancel_event.is_set():
                raise AgentExecutionCancelled(cancel_message)

            if time.monotonic() >= deadline:
                raise TimeoutError("Agent exceeded its timeout.")

            hostname = urlsplit(url).hostname or ""
            if not context.request_limiter.acquire(
                hostname, timeout=per_request_timeout
            ):
                continue

            try:
                response = (
                    client.request(method, url, headers=auth_headers)
                    if auth_headers
                    else client.request(method, url)
                )
                responses.append((url, response))
            except httpx.HTTPError:
                continue
            finally:
                context.request_limiter.release(hostname)

        return responses
    finally:
        client.close()
