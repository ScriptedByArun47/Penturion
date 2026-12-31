"""Central external-tool binary resolver for PENTURION agents."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from app.config import settings


def _candidate_bin_dirs() -> tuple[Path, ...]:
    dirs: list[Path] = []
    if settings.tools_bin_dir:
        for part in settings.tools_bin_dir.split(os.pathsep):
            if part.strip():
                dirs.append(Path(part.strip()).expanduser())

    dirs.extend(
        [
            Path.home() / "go" / "bin",
            Path("/root/go/bin"),
            Path("/home/arun1x/go/bin"),
            Path("/usr/local/go/bin"),
            Path("/opt/bb-venv/bin"),
            Path(settings.bugbounty_tools_dir).expanduser(),
        ]
    )
    return tuple(dirs)


def resolve_tool_binary(tool_name: str) -> str | None:
    """Locate an external CLI binary on PATH or in configured Go/venv directories."""
    if os.getenv("PENTURION_DISABLE_EXTERNAL_TOOLS") == "1":
        return None

    found = shutil.which(tool_name)
    if found:
        return found

    for directory in _candidate_bin_dirs():
        candidate = directory / tool_name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    return None


def resolve_python_script_tool(relative_script_path: str) -> tuple[str, str] | None:
    """Locate a Python-based security tool under BUGBOUNTY_TOOLS_DIR and its venv Python."""
    if os.getenv("PENTURION_DISABLE_EXTERNAL_TOOLS") == "1":
        return None

    base_dir = Path(settings.bugbounty_tools_dir).expanduser()
    script_path = base_dir / relative_script_path
    if not script_path.is_file():
        return None

    py_candidate = Path(settings.bugbounty_python_path).expanduser()
    python_exe = (
        str(py_candidate)
        if py_candidate.is_file() and os.access(py_candidate, os.X_OK)
        else (shutil.which("python3") or "python3")
    )
    return python_exe, str(script_path)
