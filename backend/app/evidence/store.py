"""Filesystem evidence artifact storage for PENTURION."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.config import settings


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _validate_id(value: str, label: str) -> str:
    if not _SAFE_ID_RE.match(value):
        raise ValueError(f"Invalid {label} for evidence storage")
    return value


def _evidence_dir(base_dir: Path | None = None) -> Path:
    root = base_dir if base_dir is not None else settings.data_dir / "evidence"
    root.mkdir(parents=True, exist_ok=True)
    return root


def save_finding_evidence(
    *,
    scan_id: str,
    finding_id: str,
    payload: dict[str, Any],
    base_dir: Path | None = None,
) -> Path:
    """Persist a structured JSON evidence artifact for a finding."""
    safe_scan = _validate_id(scan_id, "scan_id")
    safe_finding = _validate_id(finding_id, "finding_id")

    scan_dir = _evidence_dir(base_dir) / safe_scan
    scan_dir.mkdir(parents=True, exist_ok=True)

    artifact_path = scan_dir / f"{safe_finding}.json"
    artifact_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return artifact_path


def load_finding_evidence(
    *,
    scan_id: str,
    finding_id: str,
    base_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Load a stored JSON evidence artifact for a finding, or None if absent."""
    safe_scan = _validate_id(scan_id, "scan_id")
    safe_finding = _validate_id(finding_id, "finding_id")

    artifact_path = _evidence_dir(base_dir) / safe_scan / f"{safe_finding}.json"
    if not artifact_path.is_file():
        return None
    return json.loads(artifact_path.read_text(encoding="utf-8"))


def list_scan_evidence(
    *,
    scan_id: str,
    base_dir: Path | None = None,
) -> list[str]:
    """Return sorted finding IDs with stored evidence artifacts for a scan."""
    safe_scan = _validate_id(scan_id, "scan_id")
    scan_dir = _evidence_dir(base_dir) / safe_scan
    if not scan_dir.is_dir():
        return []
    return sorted(p.stem for p in scan_dir.glob("*.json"))
