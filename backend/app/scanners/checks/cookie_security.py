"""A15 Cookie Security Analysis agent with session vs. client-cookie filtering."""

from __future__ import annotations

from typing import Callable
from urllib.parse import urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled


_CLIENT_READABLE_COOKIES = (
    "xsrf",
    "csrf",
    "_ga",
    "_gid",
    "_gat",
    "theme",
    "lang",
    "locale",
)

_SESSION_COOKIE_HINTS = (
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "login",
    "user",
)

_CSRF_PARAM_HINTS = (
    "csrf",
    "xsrf",
    "authenticity_token",
    "__requestverificationtoken",
    "_token",
    "anti_forgery",
)


def _parse_cookie_header(raw_header: str) -> tuple[str, set[str]]:
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    name = parts[0].split("=", 1)[0].strip() if parts else "unknown"
    attrs = {part.lower() for part in parts[1:]}
    return name, attrs


def _mask_cookie_header(raw_header: str) -> str:
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    if not parts:
        return ""
    if "=" in parts[0]:
        name, val = parts[0].split("=", 1)
        masked_val = f"{val[:4]}..." if len(val) > 4 else "***"
        parts[0] = f"{name}={masked_val}"
    return "; ".join(parts)


class CookieSecurityAgent:
    """Analyze Set-Cookie security attributes (Secure, HttpOnly, SameSite)."""

    agent_id = "A15"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Cookie security analysis was cancelled.",
            )

            findings: list[ScanFinding] = []
            seen: set[tuple[str, str, str]] = set()
            weak_samesite_sessions_by_host: dict[str, set[str]] = {}
            csrf_cookie_hosts: set[str] = set()

            for url, response in responses:
                parsed = urlsplit(url)
                host = parsed.netloc.lower()
                is_https = parsed.scheme.lower() == "https"
                raw_cookies = response.headers.get_list("set-cookie")

                for raw_cookie in raw_cookies:
                    name, attrs = _parse_cookie_header(raw_cookie)
                    lower_name = name.lower()
                    is_client_readable = any(c in lower_name for c in _CLIENT_READABLE_COOKIES)
                    is_session = any(s in lower_name for s in _SESSION_COOKIE_HINTS)
                    has_samesite = any(a.startswith("samesite=") for a in attrs)
                    samesite_val = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), None)
                    if "csrf" in lower_name or "xsrf" in lower_name:
                        csrf_cookie_hosts.add(host)
                    if is_session and (not has_samesite or samesite_val == "none"):
                        weak_samesite_sessions_by_host.setdefault(host, set()).add(name)
                    masked_raw = _mask_cookie_header(raw_cookie)

                    if is_https and "secure" not in attrs:
                        key = (host, name, "secure")
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                ScanFinding(
                                    title=f"Cookie '{name}' missing Secure attribute",
                                    severity="low",
                                    description=(
                                        "Cookies set over HTTPS without the Secure flag "
                                        "may be transmitted over unencrypted HTTP."
                                    ),
                                    evidence={
                                        "url": url,
                                        "cookie": name,
                                        "attributes_present": sorted(attrs),
                                        "set_cookie_masked": masked_raw,
                                        "is_session_cookie": is_session,
                                        "confidence": "high",
                                    },
                                    remediation="Add the Secure attribute to the cookie.",
                                )
                            )

                    # Skip HttpOnly warnings for cookies designed to be read by JS (e.g. CSRF/analytics).
                    if "httponly" not in attrs and not is_client_readable:
                        key = (host, name, "httponly")
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                ScanFinding(
                                    title=f"Cookie '{name}' missing HttpOnly attribute",
                                    severity="medium" if is_session else "low",
                                    description=(
                                        "Cookies without HttpOnly are accessible to "
                                        "client-side JavaScript."
                                    ),
                                    evidence={
                                        "url": url,
                                        "cookie": name,
                                        "attributes_present": sorted(attrs),
                                        "set_cookie_masked": masked_raw,
                                        "is_session_cookie": is_session,
                                        "confidence": "high" if is_session else "medium",
                                    },
                                    remediation=(
                                        "Add the HttpOnly attribute if the cookie is "
                                        "not required by client-side scripts."
                                    ),
                                )
                            )

                    if not has_samesite:
                        key = (host, name, "samesite")
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                ScanFinding(
                                    title=f"Cookie '{name}' missing SameSite attribute",
                                    severity="informational",
                                    description=(
                                        "Setting SameSite helps protect cookies against "
                                        "cross-site request forgery (CSRF)."
                                    ),
                                    evidence={
                                        "url": url,
                                        "cookie": name,
                                        "attributes_present": sorted(attrs),
                                        "set_cookie_masked": masked_raw,
                                        "confidence": "high",
                                    },
                                    remediation=(
                                        "Configure SameSite=Lax or SameSite=Strict "
                                        "unless cross-site delivery is required."
                                    ),
                                )
                            )

                    domain_attr = next((a.split("=", 1)[1] for a in attrs if a.startswith("domain=")), None)
                    path_attr = next((a.split("=", 1)[1] for a in attrs if a.startswith("path=")), None)

                    if is_session and domain_attr:
                        key = (host, name, "broad_domain")
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                ScanFinding(
                                    title=f"Session cookie '{name}' sets overly broad Domain attribute",
                                    severity="low",
                                    description=(
                                        f"Setting Domain={domain_attr} exposes the session cookie to "
                                        "all subdomains instead of scoping it as a host-only cookie."
                                    ),
                                    evidence={
                                        "url": url,
                                        "cookie": name,
                                        "domain": domain_attr,
                                        "path": path_attr,
                                        "set_cookie_masked": masked_raw,
                                        "confidence": "high",
                                    },
                                    remediation=(
                                        "Omit the Domain attribute (and consider the __Host- cookie prefix) "
                                        "so the session cookie is bound strictly to the issuing host."
                                    ),
                                )
                            )

                    if name.startswith("__Host-") and (not is_https or "secure" not in attrs or domain_attr or path_attr != "/"):
                        key = (host, name, "host_prefix_violation")
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                ScanFinding(
                                    title=f"Cookie '{name}' violates __Host- prefix requirements",
                                    severity="low",
                                    description=(
                                        "Cookies using the __Host- prefix must be set over HTTPS with Secure, "
                                        "Path=/, and no Domain attribute."
                                    ),
                                    evidence={
                                        "url": url,
                                        "cookie": name,
                                        "domain": domain_attr,
                                        "path": path_attr,
                                        "set_cookie_masked": masked_raw,
                                        "confidence": "high",
                                    },
                                    remediation="Ensure __Host- cookies include Secure, Path=/, and omit Domain.",
                                )
                            )

            # Correlate weak SameSite session cookies with A05 POST forms lacking CSRF tokens
            for asset in context.discovered_assets:
                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type != "endpoint":
                    continue
                method = str(asset.metadata.get("method") or "GET").upper()
                form_params = asset.metadata.get("form_params")
                if method != "POST" or not isinstance(form_params, list) or not form_params:
                    continue
                if asset.metadata.get("openapi_path"):
                    continue

                form_host = urlsplit(asset.value).netloc.lower()
                weak_cookies = weak_samesite_sessions_by_host.get(form_host)
                if not weak_cookies or form_host in csrf_cookie_hosts:
                    continue

                has_csrf_field = any(
                    isinstance(p, str) and any(h in p.lower() for h in _CSRF_PARAM_HINTS)
                    for p in form_params
                )
                if has_csrf_field:
                    continue

                key = (form_host, asset.value, "missing_csrf_protection")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        ScanFinding(
                            title="State-changing POST form lacks CSRF protection",
                            severity="medium",
                            description=(
                                "A POST form was discovered without a visible anti-CSRF token field while "
                                "session cookies on this host lack SameSite=Lax or SameSite=Strict."
                            ),
                            evidence={
                                "url": asset.value,
                                "method": "POST",
                                "form_params": [str(p) for p in form_params],
                                "weak_session_cookies": sorted(weak_cookies),
                                "confidence": "medium",
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                            },
                            remediation=(
                                "Include an unpredictable anti-CSRF token in state-changing POST forms "
                                "and set SameSite=Lax or SameSite=Strict on session cookies."
                            ),
                        )
                    )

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
                error=f"Cookie security analysis failed: {exc}",
            )
