"""Tests for CVSS v3.1 scoring and Finding CVSS persistence."""

import pytest

from app.findings.cvss import (
    calculate_cvss31_base_score,
    default_cvss_for_severity,
)


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_calculate_cvss31_base_score(vector, expected):
    assert calculate_cvss31_base_score(vector) == expected


def test_calculate_cvss31_rejects_invalid_vectors():
    with pytest.raises(ValueError):
        calculate_cvss31_base_score("CVSS:2.0/AV:N")

    with pytest.raises(ValueError):
        calculate_cvss31_base_score("CVSS:3.1/AV:N/AC:L")

    with pytest.raises(ValueError):
        calculate_cvss31_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_default_cvss_for_severity():
    score, vector = default_cvss_for_severity("high")
    assert score == 7.5
    assert calculate_cvss31_base_score(vector) == score
