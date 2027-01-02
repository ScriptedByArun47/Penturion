"""A06 Technology Fingerprinting agent (WhatWeb + expanded Python signatures)."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Callable

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import collect_target_urls, request_urls
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.tool_runner import resolve_tool_binary


META_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)

BODY_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WordPress", re.compile(r"/wp-content/|/wp-includes/", re.IGNORECASE)),
    ("WordPress", re.compile(r"wp-emoji-release\.min\.js\?ver=(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("Next.js", re.compile(r"__NEXT_DATA__|/_next/static/", re.IGNORECASE)),
    ("Django", re.compile(r"csrfmiddlewaretoken", re.IGNORECASE)),
    ("React", re.compile(r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__", re.IGNORECASE)),
    ("Vue.js", re.compile(r"__VUE__|data-v-[0-9a-f]{6,}", re.IGNORECASE)),
    ("Angular", re.compile(r"\bng-version=[\"'](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("SvelteKit", re.compile(r"__sveltekit_|_app/immutable/", re.IGNORECASE)),
    ("Laravel", re.compile(r"laravel_session|XSRF-TOKEN", re.IGNORECASE)),
    ("Spring Boot", re.compile(r"Whitelabel Error Page", re.IGNORECASE)),
    ("Swagger UI", re.compile(r"swagger-ui-bundle\.js|SwaggerUIBundle", re.IGNORECASE)),
    ("GraphQL", re.compile(r"__APOLLO_STATE__|GraphiQL", re.IGNORECASE)),
    ("Shopify", re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.IGNORECASE)),
    ("jQuery", re.compile(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", re.IGNORECASE)),
    ("Bootstrap", re.compile(r"bootstrap[-.](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)", re.IGNORECASE)),
)

HEADER_SIGNATURES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("cf-ray", "Cloudflare", re.compile(r".+")),
    ("x-vercel-id", "Vercel", re.compile(r".+")),
    ("x-amz-cf-id", "Amazon CloudFront", re.compile(r".+")),
    ("x-amz-apigw-id", "AWS API Gateway", re.compile(r".+")),
    ("x-drupal-cache", "Drupal", re.compile(r".+")),
    ("x-aspnet-version", "ASP.NET", re.compile(r".+")),
    ("x-nextjs-cache", "Next.js", re.compile(r".+")),
    ("x-shopify-stage", "Shopify", re.compile(r".+")),
    ("x-magento-vary", "Magento", re.compile(r".+")),
    ("x-github-request-id", "GitHub Pages", re.compile(r".+")),
    ("x-envoy-upstream-service-time", "Envoy", re.compile(r".+")),
)

COOKIE_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PHP", re.compile(r"\bPHPSESSID=", re.IGNORECASE)),
    ("Java / Servlet", re.compile(r"\bJSESSIONID=", re.IGNORECASE)),
    ("ASP.NET", re.compile(r"\bASP\.NET_SessionId=", re.IGNORECASE)),
    ("Laravel", re.compile(r"\blaravel_session=", re.IGNORECASE)),
    ("Express / Node.js", re.compile(r"\bconnect\.sid=", re.IGNORECASE)),
    ("Ruby on Rails", re.compile(r"\b_rails_session=", re.IGNORECASE)),
)


_IGNORED_TECH_LABELS = frozenset(
    {"title", "ip", "country", "httpserver", "cookies", "script", "x-powered-by"}
)


def _split_tech_name_version(raw: str) -> tuple[str, str | None]:
    cleaned = raw.strip()
    if "/" in cleaned and " / " not in cleaned:
        name, ver = cleaned.split("/", 1)
        name = name.strip()
        ver_tok = ver.strip().split(" ", 1)[0]
        if ver_tok and ver_tok[0].isdigit():
            return name, ver_tok
    return cleaned, None


def parse_whatweb_json(raw_text: str) -> list[tuple[str, str]]:
    """Parse WhatWeb --log-json=- output into (tech_name, url) tuples."""
    found: list[tuple[str, str]] = []
    try:
        items = json.loads(raw_text)
    except ValueError:
        return found
    if not isinstance(items, list):
        return found

    for entry in items:
        if not isinstance(entry, dict):
            continue
        target_url = str(entry.get("target") or "")
        plugins = entry.get("plugins")
        if not isinstance(plugins, dict):
            continue
        for plugin_name, details in plugins.items():
            if plugin_name.lower() in _IGNORED_TECH_LABELS:
                continue
            version = None
            if isinstance(details, dict):
                vers = details.get("version")
                if isinstance(vers, list) and vers:
                    version = str(vers[0]).strip()
            label = f"{plugin_name}/{version}" if version else plugin_name
            found.append((label, target_url))
    return found


def _run_whatweb(urls: list[str], timeout_seconds: float) -> str | None:
    binary = resolve_tool_binary("whatweb")
    if not binary or not urls:
        return None
    cmd = [binary, "--quiet", "--log-json=-", *urls[:10]]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=float(max(10.0, min(timeout_seconds, 45.0))),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return proc.stdout


class TechnologyFingerprintingAgent:
    """Identify web frameworks, servers, and technologies from HTTP responses."""

    agent_id = "A06"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        enable_external_tool: bool = True,
        whatweb_runner: Callable[[list[str], float], str | None] | None = None,
    ) -> None:
        self._custom_client = client_factory is not None
        self._client_factory = client_factory
        self._enable_external_tool = enable_external_tool
        self._whatweb_runner = whatweb_runner

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        try:
            responses = request_urls(
                context=context,
                method="GET",
                client_factory=self._client_factory,
                cancel_message="Technology fingerprinting was cancelled.",
            )

            seen: dict[tuple[str, str], AssetCandidate] = {}

            def add_tech(name: str, url: str, source: str) -> None:
                cleaned = name.strip()
                if not cleaned or cleaned.lower() in _IGNORED_TECH_LABELS:
                    return
                tech_name, tech_ver = _split_tech_name_version(cleaned)
                if not tech_name or tech_name.lower() in _IGNORED_TECH_LABELS:
                    return
                key = (tech_name.lower(), url)
                existing = seen.get(key)
                if existing is not None:
                    # Merge unversioned entry (e.g. "PHP") with versioned entry ("PHP/8.6.0")
                    if existing.metadata.get("version") or not tech_ver:
                        return
                seen[key] = AssetCandidate(
                    value=f"{tech_name}/{tech_ver}" if tech_ver else tech_name,
                    asset_type="technology",
                    metadata={
                        "url": url,
                        "source": source,
                        "name": tech_name,
                        "version": tech_ver,
                    },
                )

            if self._enable_external_tool and not self._custom_client:
                urls = collect_target_urls(context)
                if urls:
                    raw_ww = (self._whatweb_runner or _run_whatweb)(
                        urls,
                        float(context.timeout_seconds),
                    )
                    if raw_ww:
                        for tech_label, tech_url in parse_whatweb_json(raw_ww):
                            add_tech(tech_label, tech_url or urls[0], "whatweb")

            for url, response in responses:
                for header in ("server", "x-powered-by", "x-generator"):
                    val = response.headers.get(header)
                    if val:
                        add_tech(val, url, f"header:{header}")

                for header_name, tech_label, pattern in HEADER_SIGNATURES:
                    hval = response.headers.get(header_name)
                    if hval and pattern.search(hval):
                        add_tech(tech_label, url, f"header:{header_name}")

                for raw_cookie in response.headers.get_list("set-cookie"):
                    for tech_label, pattern in COOKIE_SIGNATURES:
                        if pattern.search(raw_cookie):
                            add_tech(tech_label, url, "header:set-cookie")

                body = response.text or ""
                for match in META_GENERATOR_RE.finditer(body):
                    add_tech(match.group(1), url, "meta:generator")

                for tech_name, pattern in BODY_SIGNATURES:
                    m = pattern.search(body)
                    if m:
                        if m.lastindex and tech_name in {"jQuery", "Bootstrap", "WordPress"}:
                            add_tech(f"{tech_name}/{m.group(1)}", url, "body:signature")
                        else:
                            add_tech(tech_name, url, "body:signature")

            candidates = list(seen.values())
            tech_list = [
                {"name": c.metadata.get("name"), "version": c.metadata.get("version"), "url": c.metadata.get("url")}
                for c in candidates
            ]
            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                asset_candidates=tuple(candidates),
                metadata={
                    "technologies": tech_list,
                    "status": "completed" if candidates else "no_results",
                    "status_reason": (
                        f"Identified {len(candidates)} technologies"
                        if candidates
                        else "No technology signatures matched HTTP responses"
                    ),
                },
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Technology fingerprinting failed: {exc}",
            )
