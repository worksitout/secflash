"""Tests for sorting the "fixed in" versions of a package finding: versions whose parts mix
numbers and text (Python's 5.1rc1, 4.2.b1) once crashed the whole code scan.
Uses: worker.jobs.code_deps. Used by: pytest.
"""

from worker.jobs import code_deps


def _vuln(*fixed: str) -> dict[str, object]:
    return {"affected": [{"ranges": [{"events": [{"fixed": f} for f in fixed]}]}]}


def test_fixed_versions_sort_when_parts_mix_numbers_and_text() -> None:
    got = code_deps._fixed([_vuln("5.1rc1", "5.1", "4.2.b1", "4.2.16", "10.0", "9.9")])
    assert got == ["4.2.16", "4.2.b1", "5.1", "5.1rc1", "9.9", "10.0"]


def test_plain_versions_sort_by_number_not_text() -> None:
    assert code_deps._fixed([_vuln("1.10.0", "1.9.0", "1.2.0")]) == ["1.2.0", "1.9.0", "1.10.0"]
