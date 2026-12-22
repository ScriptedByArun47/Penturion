"""CVSS v3.1 Base Score calculation and severity defaults for PENTURION."""

from __future__ import annotations

import math


_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

_SEVERITY_DEFAULTS: dict[str, tuple[float, str]] = {
    "critical": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "high": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "medium": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "low": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "informational": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


def _roundup(value: float) -> float:
    return math.ceil(round(value * 100000) / 10000) / 10.0


def calculate_cvss31_base_score(vector: str) -> float:
    """Compute the CVSS v3.1 Base Score (0.0 - 10.0) from a valid vector string."""
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Vector must start with 'CVSS:3.1/'")

    metrics: dict[str, str] = {}
    for part in vector.removeprefix("CVSS:3.1/").split("/"):
        if ":" not in part:
            raise ValueError(f"Invalid metric segment: {part}")
        key, val = part.split(":", 1)
        metrics[key] = val

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics):
        missing = sorted(required - set(metrics))
        raise ValueError(f"Missing CVSS metrics: {', '.join(missing)}")

    scope = metrics["S"]
    if scope not in {"U", "C"}:
        raise ValueError(f"Invalid Scope metric: {scope}")

    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED)[metrics["PR"]]
        ui = _UI[metrics["UI"]]
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError as exc:
        raise ValueError(f"Invalid CVSS metric value: {exc}") from exc

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = (
        min(impact + exploitability, 10.0)
        if scope == "U"
        else min(1.08 * (impact + exploitability), 10.0)
    )
    return _roundup(raw)


def default_cvss_for_severity(severity: str) -> tuple[float, str]:
    """Return baseline (cvss_score, cvss_vector) for a normalized severity."""
    return _SEVERITY_DEFAULTS.get(
        severity.lower(),
        _SEVERITY_DEFAULTS["informational"],
    )
