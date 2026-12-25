"""A06 Technology Fingerprinting agent."""

from __future__ import annotations

import re
from typing import Callable

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.checks._http_helper import request_urls
from app.scanners.executor import AgentExecutionCancelled


META_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)

BODY_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WordPress", re.compile(r"/wp-content/|/wp-includes/", re.IGNORECASE)),
    ("Next.js", re.compile(r"__NEXT_DATA__|/_next/static/", re.IGNORECASE)),
    ("Django", re.compile(r"csrfmiddlewaretoken", re.IGNORECASE)),
    ("React", re.compile(r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__", re.IGNORECASE)),
    ("Vue.js", re.compile(r"__VUE__|data-v-[0-9a-f]{6,}", re.IGNORECASE)),
    ("Angular", re.compile(r"\bng-version=[\"']\d+\.\d+", re.IGNORECASE)),
    ("Laravel", re.compile(r"laravel_session|XSRF-TOKEN", re.IGNORECASE)),
    ("Spring Boot", re.compile(r"Whitelabel Error Page", re.IGNORECASE)),
    ("jQuery", re.compile(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", re.IGNORECASE)),
)

HEADER_SIGNATURES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("cf-ray", "Cloudflare", re.compile(r".+")),
    ("x-vercel-id", "Vercel", re.compile(r".+")),
    ("x-amz-cf-id", "Amazon CloudFront", re.compile(r".+")),
    ("x-drupal-cache", "Drupal", re.compile(r".+")),
    ("x-aspnet-version", "ASP.NET", re.compile(r".+")),
)

COOKIE_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PHP", re.compile(r"\bPHPSESSID=", re.IGNORECASE)),
    ("Java / Servlet", re.compile(r"\bJSESSIONID=", re.IGNORECASE)),
    ("ASP.NET", re.compile(r"\bASP\.NET_SessionId=", re.IGNORECASE)),
    ("Laravel", re.compile(r"\blaravel_session=", re.IGNORECASE)),
)


class TechnologyFingerprintingAgent:
    """Identify web frameworks, servers, and technologies from HTTP responses."""

    agent_id = "A06"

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
                cancel_message="Technology fingerprinting was cancelled.",
            )

            seen: set[tuple[str, str]] = set()
            candidates: list[AssetCandidate] = []

            def add_tech(name: str, url: str, source: str) -> None:
                cleaned = name.strip()
                if not cleaned:
                    return
                key = (cleaned.lower(), url)
                if key in seen:
                    return
                seen.add(key)
                candidates.append(
                    AssetCandidate(
                        value=cleaned,
                        asset_type="technology",
                        metadata={"url": url, "source": source},
                    )
                )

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
                        if tech_name == "jQuery" and m.lastindex:
                            add_tech(f"jQuery/{m.group(1)}", url, "body:signature")
                        else:
                            add_tech(tech_name, url, "body:signature")

            return AgentResult(
                agent_id=self.agent_id,
                success=True,
                asset_candidates=tuple(candidates),
            )
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Technology fingerprinting failed: {exc}",
            )
