"""Redaction and bounded zlib compression utilities for Penturion telemetry."""

from __future__ import annotations

import re
import zlib
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.config import settings

REDACTED = "[REDACTED]"

_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "api-key",
        "x-secret-key",
    }
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "token",
        "bearer",
        "private_key",
        "session",
        "session_id",
        "sessionid",
        "csrf_token",
        "x-api-key",
        "x-auth-token",
    }
)

_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization / Cookie / Set-Cookie header lines
    (
        re.compile(
            r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n]+"
        ),
        r"\1: [REDACTED]",
    ),
    # Bearer / Basic tokens anywhere
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 [REDACTED]"),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    # Common key=value or JSON "key": "value" secrets
    (
        re.compile(
            r'(?i)(["\']?(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|token|db_password|db_user|session|session[_-]?id|csrf[_-]?token)["\']?\s*[:=]\s*)(["\']?)([^\s"\',;&}\]]+)\2'
        ),
        r"\1\2[REDACTED]\2",
    ),
    # Well-known token prefixes (AWS, GitHub, Slack, Stripe, OpenAI)
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), REDACTED),
)


def redact_text(text: str | None) -> str:
    """Redact credentials, tokens, cookies, and API keys from arbitrary text."""
    if not text:
        return ""
    result = text
    for pattern, repl in _TEXT_PATTERNS:
        result = pattern.sub(repl, result)
    return result


def redact_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values replaced by [REDACTED]."""
    if not headers:
        return {}
    sanitized: dict[str, str] = {}
    for k, v in headers.items():
        key = str(k)
        if key.lower() in _SENSITIVE_HEADER_NAMES:
            sanitized[key] = REDACTED
        else:
            sanitized[key] = redact_text(str(v))
    return sanitized


def redact_url(url: str) -> str:
    """Redact userinfo and sensitive query parameters from a URL."""
    if not url:
        return ""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return redact_text(url)

    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{host_part}"

    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.lower() in _SENSITIVE_KEY_NAMES:
                redacted_pairs.append((k, REDACTED))
            else:
                redacted_pairs.append((k, redact_text(v)))
        query = urlencode(redacted_pairs)

    return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


def redact_json(obj: Any) -> Any:
    """Recursively redact sensitive keys and string values inside JSON-like structures."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if key_str.lower() in _SENSITIVE_KEY_NAMES:
                out[key_str] = REDACTED
            else:
                out[key_str] = redact_json(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_json(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def compress_and_limit(text: str | None, max_bytes: int | None = None) -> tuple[bytes | None, bool]:
    """Redact, truncate to max_bytes, and zlib-compress a body or tool output."""
    if not text:
        return None, False
    redacted = redact_text(text)
    raw = redacted.encode("utf-8", errors="replace")
    limit = max_bytes if max_bytes is not None else settings.max_raw_body_bytes
    truncated = False
    if limit > 0 and len(raw) > limit:
        raw = raw[:limit]
        truncated = True
    return zlib.compress(raw, level=6), truncated


def decompress_text(blob: bytes | None) -> str:
    """Decompress a zlib-compressed UTF-8 blob stored in telemetry tables."""
    if not blob:
        return ""
    try:
        return zlib.decompress(blob).decode("utf-8", errors="replace")
    except zlib.error:
        return ""
