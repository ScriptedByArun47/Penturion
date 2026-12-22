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

                if "cf-ray" in response.headers:
                    add_tech("Cloudflare", url, "header:cf-ray")

                body = response.text or ""
                for match in META_GENERATOR_RE.finditer(body):
                    add_tech(match.group(1), url, "meta:generator")

                for tech_name, pattern in BODY_SIGNATURES:
                    if pattern.search(body):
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
