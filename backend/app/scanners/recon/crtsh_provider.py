"""Passive subdomain discovery using Certificate Transparency and fallback APIs."""

import json
import logging
from threading import Event

import httpx

from app.scanners.executor import AgentExecutionCancelled
from app.scanners.transport.pinned_http import create_pinned_client

logger = logging.getLogger(__name__)

_TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}


class CrtShSubdomainProvider:
    ENDPOINT = "https://crt.sh/"
    CERTSPOTTER_ENDPOINT = "https://api.certspotter.com/v1/issuances"
    ANUBIS_ENDPOINT = "https://jldc.me/anubis/subdomains/{domain}"
    HACKERTARGET_ENDPOINT = "https://api.hackertarget.com/hostsearch/"
    MAX_RESPONSE_BYTES = 5 * 1024 * 1024
    CHUNK_SIZE = 64 * 1024

    def __init__(
        self,
        client: httpx.Client | None = None,
        *,
        enable_fallbacks: bool | None = None,
        max_retries: int = 2,
    ):
        self.client = client
        self.enable_fallbacks = (
            enable_fallbacks if enable_fallbacks is not None else client is None
        )
        self.max_retries = max(0, max_retries)

    def _fetch_crtsh(
        self,
        client: httpx.Client,
        *,
        root_domain: str,
        timeout_seconds: int,
        cancel_event: Event,
    ) -> list[str]:
        body = bytearray()

        with client.stream(
            "GET",
            self.ENDPOINT,
            params={
                "q": f"%.{root_domain}",
                "output": "json",
            },
            timeout=float(timeout_seconds),
        ) as response:
            if cancel_event.is_set():
                raise AgentExecutionCancelled(
                    "Certificate Transparency lookup cancelled."
                )

            response.raise_for_status()

            for chunk in response.iter_bytes(chunk_size=self.CHUNK_SIZE):
                if cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "Certificate Transparency lookup cancelled."
                    )

                if len(body) + len(chunk) > self.MAX_RESPONSE_BYTES:
                    raise ValueError(
                        "Certificate Transparency response exceeds size limit"
                    )

                body.extend(chunk)

        if cancel_event.is_set():
            raise AgentExecutionCancelled(
                "Certificate Transparency lookup cancelled."
            )

        data = json.loads(body)

        if not isinstance(data, list):
            raise ValueError(
                "Invalid Certificate Transparency response structure"
            )

        results: list[str] = []
        seen: set[str] = set()

        for record in data:
            if not isinstance(record, dict):
                raise ValueError("Invalid certificate record structure")

            names = record.get("name_value")

            if not isinstance(names, str):
                raise ValueError("Certificate record is missing name_value")

            for hostname in names.splitlines():
                hostname = hostname.strip()

                if hostname and hostname not in seen:
                    seen.add(hostname)
                    results.append(hostname)

        return results

    def _fetch_fallback_sources(
        self,
        client: httpx.Client,
        *,
        root_domain: str,
        timeout_seconds: int,
        cancel_event: Event,
    ) -> list[str]:
        """Query secondary passive subdomain APIs when crt.sh is unavailable."""
        per_source_timeout = float(max(5, min(timeout_seconds, 15)))
        results: list[str] = []
        seen: set[str] = set()

        def _add(host: str) -> None:
            cleaned = host.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                results.append(cleaned)

        # 1. CertSpotter CT API
        if not cancel_event.is_set():
            try:
                resp = client.get(
                    self.CERTSPOTTER_ENDPOINT,
                    params={
                        "domain": root_domain,
                        "include_subdomains": "true",
                        "expand": "dns_names",
                    },
                    timeout=per_source_timeout,
                )
                if resp.status_code == 200:
                    payload = resp.json()
                    if isinstance(payload, list):
                        for item in payload:
                            if isinstance(item, dict) and isinstance(
                                item.get("dns_names"), list
                            ):
                                for name in item["dns_names"]:
                                    if isinstance(name, str):
                                        _add(name)
            except (httpx.HTTPError, ValueError):
                pass

        # 2. AnubisDB passive subdomain API
        if not cancel_event.is_set():
            try:
                resp = client.get(
                    self.ANUBIS_ENDPOINT.format(domain=root_domain),
                    timeout=per_source_timeout,
                )
                if resp.status_code == 200:
                    payload = resp.json()
                    if isinstance(payload, list):
                        for name in payload:
                            if isinstance(name, str):
                                _add(name)
            except (httpx.HTTPError, ValueError):
                pass

        # 3. HackerTarget passive hostsearch
        if not cancel_event.is_set():
            try:
                resp = client.get(
                    self.HACKERTARGET_ENDPOINT,
                    params={"q": root_domain},
                    timeout=per_source_timeout,
                )
                if resp.status_code == 200:
                    text = resp.text.strip()
                    if text and not text.lower().startswith(
                        ("error", "api count exceeded")
                    ):
                        for line in text.splitlines():
                            host_part = line.split(",", 1)[0].strip()
                            if host_part:
                                _add(host_part)
            except (httpx.HTTPError, ValueError):
                pass

        return results

    def discover(
        self,
        *,
        root_domain: str,
        timeout_seconds: int,
        cancel_event: Event,
    ) -> list[str]:

        if not root_domain:
            raise ValueError("Root domain must not be empty")

        if timeout_seconds <= 0:
            raise ValueError("Timeout must be greater than zero")

        if cancel_event.is_set():
            raise AgentExecutionCancelled(
                "Certificate Transparency lookup cancelled."
            )

        owns_client = self.client is None

        client = self.client or create_pinned_client(
            timeout=float(timeout_seconds)
        )

        try:
            last_exc: Exception | None = None
            attempts = 1 + (self.max_retries if self.client is None else 0)

            for attempt in range(attempts):
                if cancel_event.is_set():
                    raise AgentExecutionCancelled(
                        "Certificate Transparency lookup cancelled."
                    )
                try:
                    return self._fetch_crtsh(
                        client,
                        root_domain=root_domain,
                        timeout_seconds=timeout_seconds,
                        cancel_event=cancel_event,
                    )
                except AgentExecutionCancelled:
                    raise
                except httpx.HTTPStatusError as exc:
                    last_exc = exc
                    if (
                        exc.response.status_code not in _TRANSIENT_STATUS_CODES
                        or attempt + 1 >= attempts
                    ):
                        break
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_exc = exc
                    if attempt + 1 >= attempts:
                        break

                if cancel_event.wait(0.75 * (attempt + 1)):
                    raise AgentExecutionCancelled(
                        "Certificate Transparency lookup cancelled."
                    )

            if not self.enable_fallbacks:
                if last_exc is not None:
                    raise last_exc
                return []

            logger.warning(
                "crt.sh lookup failed for %s (%s); trying passive fallbacks.",
                root_domain,
                last_exc,
            )
            return self._fetch_fallback_sources(
                client,
                root_domain=root_domain,
                timeout_seconds=timeout_seconds,
                cancel_event=cancel_event,
            )

        finally:
            if owns_client:
                client.close()