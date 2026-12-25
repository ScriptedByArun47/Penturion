"""A10 Secret and Credential Analysis agent (optional Gitleaks/TruffleHog + Python fallback)."""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.agent_result import AgentResult
from app.scanners.base import ScanFinding
from app.scanners.executor import AgentExecutionCancelled
from app.scanners.tool_runner import resolve_tool_binary


SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str], bool], ...] = (
    (
        "AWS Access Key ID",
        "high",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        False,
    ),
    (
        "GitHub Personal Access Token",
        "critical",
        re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
        False,
    ),
    (
        "Stripe Live Secret Key",
        "critical",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        False,
    ),
    (
        "Private Key Material",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        False,
    ),
    (
        "Hardcoded API Secret Assignment",
        "medium",
        re.compile(
            r"""(?:api_key|apikey|secret_key|auth_token|client_secret)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']""",
            re.IGNORECASE,
        ),
        True,
    ),
)

_PLACEHOLDER_FRAGMENTS = (
    "example",
    "placeholder",
    "your_",
    "dummy",
    "sample",
    "test_key",
    "changeme",
    "xxxxxxxx",
    "12345678",
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_likely_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(frag in lower for frag in _PLACEHOLDER_FRAGMENTS):
        return True
    if len(set(value)) <= 4:
        return True
    return False


def _mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def parse_gitleaks_json(
    raw_json: str,
    file_to_asset: dict[str, str],
) -> list[ScanFinding]:
    """Parse Gitleaks JSON report into deduplicated ScanFindings with masked secrets."""
    try:
        items = json.loads(raw_json)
    except ValueError:
        return []
    if not isinstance(items, list):
        return []

    findings: list[ScanFinding] = []
    seen: set[tuple[str, str, str]] = set()

    for item in items:
        if not isinstance(item, dict):
            continue
        secret_val = str(item.get("Secret") or item.get("Match") or "")
        if not secret_val:
            continue

        rule_id = str(item.get("RuleID") or item.get("Description") or "Secret")
        if "generic" in rule_id.lower() and _is_likely_placeholder(secret_val):
            continue
        file_path = str(item.get("File") or "")
        asset_url = file_to_asset.get(Path(file_path).name, file_path)
        masked = _mask_secret(secret_val)
        dedup_key = (asset_url, rule_id, masked)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        line_num = item.get("StartLine")
        findings.append(
            ScanFinding(
                title=f"{rule_id} exposed in JavaScript asset",
                severity="high",
                description=(
                    f"Gitleaks detected a '{rule_id}' secret pattern in "
                    "client-side JavaScript."
                ),
                evidence={
                    "source": "gitleaks",
                    "asset": asset_url,
                    "pattern": rule_id,
                    "masked_match": masked,
                    "line_number": line_num,
                    "entropy": round(_shannon_entropy(secret_val), 2),
                    "confidence": "high",
                },
                remediation=(
                    "Remove secrets from client-side code, rotate any exposed "
                    "credentials, and move sensitive operations to the backend."
                ),
            )
        )
    return findings


def parse_trufflehog_jsonl(
    lines: list[str],
    file_to_asset: dict[str, str],
) -> list[ScanFinding]:
    """Parse TruffleHog --json lines into ScanFindings with live/verified status."""
    findings: list[ScanFinding] = []
    seen: set[tuple[str, str, str]] = set()

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue

        raw_secret = str(item.get("Raw") or "")
        if not raw_secret:
            continue

        detector = str(item.get("DetectorName") or "Secret")
        verified = bool(item.get("Verified", False))
        source_meta = item.get("SourceMetadata") if isinstance(item.get("SourceMetadata"), dict) else {}
        data_meta = source_meta.get("Data") if isinstance(source_meta.get("Data"), dict) else {}
        fs_meta = data_meta.get("Filesystem") if isinstance(data_meta.get("Filesystem"), dict) else {}
        file_path = str(fs_meta.get("file") or "")
        asset_url = file_to_asset.get(Path(file_path).name, file_path)
        masked = _mask_secret(raw_secret)
        dedup_key = (asset_url, detector, masked)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        findings.append(
            ScanFinding(
                title=(
                    f"Verified active {detector} secret exposed in JavaScript asset"
                    if verified
                    else f"{detector} secret exposed in JavaScript asset"
                ),
                severity="critical" if verified else "high",
                description=(
                    f"TruffleHog detected a {detector} credential in client-side JavaScript "
                    + ("and verified it is currently active/live." if verified else "(unverified/revoked).")
                ),
                evidence={
                    "source": "trufflehog",
                    "asset": asset_url,
                    "pattern": detector,
                    "masked_match": masked,
                    "verified": verified,
                    "line_number": fs_meta.get("line"),
                    "entropy": round(_shannon_entropy(raw_secret), 2),
                    "confidence": "high",
                },
                remediation=(
                    "Immediately revoke and rotate the exposed credential, remove it from "
                    "client-side code, and move sensitive operations to the backend."
                ),
            )
        )
    return findings


class SecretAnalysisAgent:
    """Analyze discovered JavaScript assets for exposed secrets (TruffleHog, Gitleaks + Python)."""

    agent_id = "A10"

    def __init__(
        self,
        enable_external_tool: bool = True,
        gitleaks_runner: Callable[[Path], str | None] | None = None,
        trufflehog_runner: Callable[[Path], list[str] | None] | None = None,
    ) -> None:
        self._enable_external_tool = enable_external_tool
        self._gitleaks_runner = gitleaks_runner
        self._trufflehog_runner = trufflehog_runner

    def _run_trufflehog(self, scan_dir: Path, timeout_seconds: float) -> list[str] | None:
        if self._trufflehog_runner is not None:
            return self._trufflehog_runner(scan_dir)

        th_bin = resolve_tool_binary("trufflehog")
        if not th_bin:
            return None

        cmd = [th_bin, "filesystem", "--json", "--no-update", str(scan_dir)]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(5.0, min(timeout_seconds, 60.0)),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

        if proc.returncode not in (0, 183) or not proc.stdout.strip():
            return None
        return proc.stdout.splitlines()

    def _run_gitleaks(self, scan_dir: Path, timeout_seconds: float) -> str | None:
        if self._gitleaks_runner is not None:
            return self._gitleaks_runner(scan_dir)

        gitleaks_bin = resolve_tool_binary("gitleaks")
        if not gitleaks_bin:
            return None

        report_path = scan_dir / "gitleaks-report.json"
        cmd = [
            gitleaks_bin,
            "detect",
            "--no-git",
            "--source",
            str(scan_dir),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
        ]
        try:
            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(5.0, min(timeout_seconds, 60.0)),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

        if not report_path.is_file():
            return None
        try:
            return report_path.read_text(encoding="utf-8")
        except OSError:
            return None

    def execute(self, context: AgentExecutionContext) -> AgentResult:
        if context.cancel_event.is_set():
            raise AgentExecutionCancelled("Secret analysis was cancelled.")

        try:
            js_assets: list[tuple[str, str]] = []
            for asset in context.discovered_assets:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("Secret analysis was cancelled.")
                if asset.scope_status not in (None, "in_scope"):
                    continue
                if asset.asset_type not in {"javascript_asset", "source_map"}:
                    continue
                content = asset.metadata.get("content")
                if isinstance(content, str) and content:
                    js_assets.append((asset.value, content))

            if not js_assets:
                return AgentResult(agent_id=self.agent_id, success=True)

            findings: list[ScanFinding] = []
            seen: set[tuple[str, str, str]] = set()

            # 1. Optional Gitleaks pass over fetched JS files
            if self._enable_external_tool:
                with tempfile.TemporaryDirectory(prefix="penturion-secrets-") as tmpdir:
                    tmp_path = Path(tmpdir)
                    file_to_asset: dict[str, str] = {}
                    for idx, (asset_url, content) in enumerate(js_assets):
                        fname = f"asset_{idx}.js"
                        file_to_asset[fname] = asset_url
                        (tmp_path / fname).write_text(content, encoding="utf-8")

                    th_lines = self._run_trufflehog(tmp_path, float(context.timeout_seconds))
                    if th_lines:
                        for f in parse_trufflehog_jsonl(th_lines, file_to_asset):
                            dedup_key = (
                                str(f.evidence.get("asset", "")),
                                str(f.evidence.get("pattern", "")),
                                str(f.evidence.get("masked_match", "")),
                            )
                            if dedup_key not in seen:
                                seen.add(dedup_key)
                                findings.append(f)

                    raw_report = self._run_gitleaks(tmp_path, float(context.timeout_seconds))
                    if raw_report:
                        gl_findings = parse_gitleaks_json(raw_report, file_to_asset)
                        for f in gl_findings:
                            dedup_key = (
                                str(f.evidence.get("asset", "")),
                                str(f.evidence.get("pattern", "")),
                                str(f.evidence.get("masked_match", "")),
                            )
                            if not any(
                                k[0] == dedup_key[0] and k[2] == dedup_key[2]
                                for k in seen
                            ):
                                seen.add(dedup_key)
                                findings.append(f)

            # 2. Pure-Python entropy & regex analysis (fallback + complementary check)
            for asset_url, content in js_assets:
                if context.cancel_event.is_set():
                    raise AgentExecutionCancelled("Secret analysis was cancelled.")

                for label, severity, pattern, check_entropy in SECRET_PATTERNS:
                    for match in pattern.finditer(content):
                        raw_val = match.group(1) if match.lastindex else match.group(0)
                        if check_entropy:
                            if _is_likely_placeholder(raw_val):
                                continue
                            if _shannon_entropy(raw_val) < 3.1:
                                continue

                        masked = _mask_secret(raw_val)
                        dedup_key = (asset_url, label, masked)
                        if dedup_key in seen or any(
                            k[0] == asset_url and k[2] == masked for k in seen
                        ):
                            continue
                        seen.add(dedup_key)

                        line_num = content[: match.start()].count("\n") + 1
                        entropy = round(_shannon_entropy(raw_val), 2)

                        findings.append(
                            ScanFinding(
                                title=f"{label} exposed in JavaScript asset",
                                severity=severity,
                                description=(
                                    f"A high-confidence {label} pattern was detected in "
                                    f"client-side JavaScript at line {line_num}."
                                ),
                                evidence={
                                    "source": "python_rules",
                                    "asset": asset_url,
                                    "pattern": label,
                                    "masked_match": masked,
                                    "line_number": line_num,
                                    "entropy": entropy,
                                    "confidence": "medium" if check_entropy else "high",
                                },
                                remediation=(
                                    "Remove secrets from client-side code, rotate any "
                                    "exposed credentials, and move sensitive operations "
                                    "to the backend."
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
                error=f"Secret analysis failed: {exc}",
            )
