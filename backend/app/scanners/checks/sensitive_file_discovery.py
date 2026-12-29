"""A08 Sensitive File Discovery agent with soft-404 and signature verification."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from app.scanners.agent_context import AgentExecutionContext, AssetCandidate
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.checks._api_discovery import discover_api_surfaces
from app.scanners.checks._http_helper import collect_target_urls, format_http_exchange
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.scope import ScopeValidationError, validate_target_in_scope
from app.scanners.transport.pinned_http import create_pinned_client


_HTML_RE = re.compile(r"^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)", re.IGNORECASE)
_ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,60}\s*=\s*\S+", re.MULTILINE)
_GIT_HEAD_RE = re.compile(r"^(?:ref:\s*refs/[A-Za-z0-9_./-]+|[0-9a-f]{40})\s*$")
_GIT_CONFIG_RE = re.compile(r"\[core\]|\[remote\s+\"origin\"\]", re.IGNORECASE)
_PHPINFO_RE = re.compile(r"PHP Version\s+\d+\.\d+|<title>phpinfo\(\)</title>", re.IGNORECASE)


@dataclass(frozen=True)
class SensitivePathSpec:
    path: str
    severity: str
    title: str
    validator_name: str
    cvss_vector: str


def _looks_like_html(text: str) -> bool:
    return bool(_HTML_RE.search(text[:512]))


def _validate_response(spec: SensitivePathSpec, response: httpx.Response) -> tuple[bool, str]:
    """Verify response content matches expected file type to eliminate soft-404 false positives."""
    content_type = response.headers.get("content-type", "").lower()
    raw = response.content or b""
    if not raw:
        return False, "empty_body"

    text = response.text or ""

    if spec.validator_name == "env":
        if "text/html" in content_type or _looks_like_html(text):
            return False, "html_response_rejected"
        if _ENV_LINE_RE.search(text):
            return True, "env_key_value_syntax"
        return False, "no_env_syntax"

    if spec.validator_name == "git_head":
        if "text/html" in content_type or _looks_like_html(text):
            return False, "html_response_rejected"
        if _GIT_HEAD_RE.match(text.strip()):
            return True, "git_head_ref_or_sha"
        return False, "invalid_git_head"

    if spec.validator_name == "git_config":
        if "text/html" in content_type or _looks_like_html(text):
            return False, "html_response_rejected"
        if _GIT_CONFIG_RE.search(text):
            return True, "git_config_section"
        return False, "invalid_git_config"

    if spec.validator_name == "json":
        if "text/html" in content_type or _looks_like_html(text):
            return False, "html_response_rejected"
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                return True, "valid_json_payload"
        except ValueError:
            pass
        return False, "invalid_json"

    if spec.validator_name == "zip":
        if "text/html" in content_type or _looks_like_html(text):
            return False, "html_response_rejected"
        if raw.startswith(b"PK\x03\x04") or "application/zip" in content_type:
            return True, "zip_magic_bytes"
        return False, "not_a_zip_archive"

    if spec.validator_name == "phpinfo":
        if _PHPINFO_RE.search(text):
            return True, "phpinfo_banner"
        return False, "no_phpinfo_marker"

    if spec.validator_name == "sql_or_bak":
        if "text/html" in content_type or _looks_like_html(text):
            return False, "html_response_rejected"
        if any(tok in text[:1024] for tok in ("CREATE TABLE", "INSERT INTO", "DB_PASSWORD", "password", "SECRET")):
            return True, "backup_or_sql_content"
        return False, "unverified_backup_content"

    return False, "unknown_validator"


SENSITIVE_PATHS: tuple[SensitivePathSpec, ...] = (
    SensitivePathSpec(
        path="/.env",
        severity="high",
        title="Environment configuration file (.env) exposed",
        validator_name="env",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    SensitivePathSpec(
        path="/.git/HEAD",
        severity="high",
        title="Exposed Git repository metadata (/.git/HEAD)",
        validator_name="git_head",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    SensitivePathSpec(
        path="/.git/config",
        severity="high",
        title="Exposed Git configuration (/.git/config)",
        validator_name="git_config",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    SensitivePathSpec(
        path="/config.json",
        severity="medium",
        title="Exposed configuration file (/config.json)",
        validator_name="json",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    SensitivePathSpec(
        path="/config.bak",
        severity="critical",
        title="Database/application config backup is public (/config.bak)",
        validator_name="sql_or_bak",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    SensitivePathSpec(
        path="/backup.zip",
        severity="medium",
        title="Exposed backup archive (/backup.zip)",
        validator_name="zip",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    SensitivePathSpec(
        path="/phpinfo.php",
        severity="low",
        title="Exposed PHP diagnostic page (/phpinfo.php)",
        validator_name="phpinfo",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
)


class SensitiveFileDiscoveryAgent:
    """Identify exposed configuration, repository, and backup files with soft-404 filtering."""

    agent_id = "A08"

    def __init__(
        self,
        client_factory: Callable[[float], httpx.Client] | None = None,
        sensitive_paths: tuple[SensitivePathSpec, ...] = SENSITIVE_PATHS,
        enable_api_discovery: bool = True,
    ) -> None:
        self._client_factory = client_factory or (
            lambda timeout: create_pinned_client(timeout=timeout)
        )
        self._sensitive_paths = sensitive_paths
        self._enable_api_discovery = enable_api_discovery

    def _baseline_soft404(
        self,
        client: httpx.Client,
        base_url: str,
        context: AgentExecutionContext,
        hostname: str,
        timeout: float,
    ) -> tuple[str, int, str] | None:
        """Probe a random nonexistent path to detect catch-all 200 soft-404 responses."""
        canary = urljoin(base_url, f"/.penturion-soft404-{uuid.uuid4().hex[:12]}")
        try:
            validate_target_in_scope(canary, context.authorized_value, context.target_type)
        except ScopeValidationError:
            return None
        if not context.request_limiter.acquire(hostname, timeout=timeout):
            return None
        try:
            resp = client.get(canary)
            if resp.status_code == 200 and resp.content:
                ctype = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                digest = hashlib.sha256(resp.content).hexdigest()
                return digest, len(resp.content), ctype
        except httpx.HTTPError:
            return None
        finally:
            context.request_limiter.release(hostname)
        return None

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Sensitive file discovery was cancelled.")

        try:
            base_urls = collect_target_urls(context)
            dir_urls: list[str] = []
            seen_dirs: set[str] = set()
            for asset in context.discovered_assets:
                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type == "directory":
                    try:
                        validate_target_in_scope(
                            asset.value,
                            context.authorized_value,
                            context.target_type,
                        )
                    except ScopeValidationError:
                        continue
                    norm_dir = asset.value.rstrip("/") + "/"
                    if norm_dir not in seen_dirs:
                        seen_dirs.add(norm_dir)
                        dir_urls.append(norm_dir)
                        if len(dir_urls) >= 15:
                            break

            if not base_urls and not dir_urls:
                return AgentResult(agent_id=self.agent_id, success=True)

            deadline = time.monotonic() + context.timeout_seconds
            per_request_timeout = min(10.0, float(context.timeout_seconds))
            findings: list[ScanFinding] = []
            seen: set[str] = set()

            probe_targets: list[tuple[str, bool]] = [
                (u, False) for u in base_urls
            ] + [
                (d, True) for d in dir_urls if d not in base_urls
            ]

            client = self._client_factory(per_request_timeout)
            try:
                soft404_by_base: dict[str, tuple[str, int, str] | None] = {}
                for base_url, is_subdir in probe_targets:
                    hostname = urlsplit(base_url).hostname or ""
                    soft404 = self._baseline_soft404(
                        client, base_url, context, hostname, per_request_timeout
                    )
                    if not is_subdir:
                        soft404_by_base[base_url] = soft404

                    specs_to_probe = (
                        tuple(s for s in self._sensitive_paths if s.path in {"/.env", "/.git/HEAD", "/config.json", "/config.bak"})
                        if is_subdir
                        else self._sensitive_paths
                    )

                    for spec in specs_to_probe:
                        if context.cancel_event.is_set():
                            raise AgentExecutionCancelled(
                                "Sensitive file discovery was cancelled."
                            )
                        if time.monotonic() >= deadline:
                            return AgentResult(
                                agent_id=self.agent_id,
                                success=False,
                                error="Sensitive file discovery exceeded its timeout.",
                            )

                        probe_url = (
                            urljoin(base_url, spec.path.lstrip("/"))
                            if is_subdir
                            else urljoin(base_url, spec.path)
                        )
                        if probe_url in seen:
                            continue

                        try:
                            validate_target_in_scope(
                                probe_url,
                                context.authorized_value,
                                context.target_type,
                            )
                        except ScopeValidationError:
                            continue

                        if not context.request_limiter.acquire(
                            hostname, timeout=per_request_timeout
                        ):
                            continue

                        try:
                            response = client.get(probe_url)
                            if response.status_code != 200 or not response.content:
                                continue

                            # Skip if response matches catch-all soft-404 body hash or same-type baseline length
                            if soft404 is not None:
                                base_hash, base_len, base_ctype = soft404
                                probe_ctype = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                                probe_hash = hashlib.sha256(response.content).hexdigest()
                                if probe_hash == base_hash or (
                                    probe_ctype == base_ctype and abs(len(response.content) - base_len) <= 16
                                ):
                                    continue

                            matched, signature = _validate_response(spec, response)
                            if not matched:
                                continue

                            seen.add(probe_url)
                            preview = (response.text or "")[:180].strip()
                            raw_req, raw_resp = format_http_exchange(response)
                            findings.append(
                                ScanFinding(
                                    title=spec.title,
                                    severity=spec.severity,
                                    description=(
                                        f"The sensitive path {spec.path} returned HTTP 200 "
                                        f"and matched signature '{signature}'."
                                    ),
                                    evidence={
                                        "url": probe_url,
                                        "http_status": response.status_code,
                                        "content_type": response.headers.get("content-type", ""),
                                        "content_length": len(response.content),
                                        "matched_signature": signature,
                                        "body_preview": preview,
                                        "http_request": raw_req,
                                        "http_response": raw_resp,
                                        "confidence": "high",
                                        "cvss_vector": spec.cvss_vector,
                                    },
                                    remediation=(
                                        f"Restrict public access to {spec.path} or remove "
                                        "it from the web root."
                                    ),
                                )
                            )
                        except httpx.HTTPError:
                            continue
                        finally:
                            context.request_limiter.release(hostname)

                api_candidates: list[AssetCandidate] = []
                if self._enable_api_discovery and base_urls:
                    api_findings, api_candidates = discover_api_surfaces(
                        client=client,
                        base_urls=base_urls,
                        soft404_by_base=soft404_by_base,
                        context=context,
                        deadline=deadline,
                        per_request_timeout=per_request_timeout,
                    )
                    findings.extend(api_findings)

                return AgentResult(
                    agent_id=self.agent_id,
                    success=True,
                    findings=tuple(findings),
                    asset_candidates=tuple(api_candidates),
                )
            finally:
                client.close()
        except AgentExecutionCancelled:
            raise
        except Exception as exc:
            return AgentResult(
                agent_id=self.agent_id,
                success=False,
                error=f"Sensitive file discovery failed: {exc}",
            )
