"""When a Linux release stops getting security updates. Dates are the free security support end from
endoflife.date (MIT), checked on 2026-11-05: for Ubuntu the end of standard support, for Debian the
end of LTS. Paid extended support (Ubuntu Pro, Freexian) isn't counted. Add new releases here.

Uses: datetime. Used by: worker.jobs.server.machine, tests/test_server_machine.py.
"""

from datetime import date

END_OF_LIFE: dict[tuple[str, str], date] = {
    ("ubuntu", "16.04"): date(2021, 4, 2),
    ("ubuntu", "18.04"): date(2023, 5, 31),
    ("ubuntu", "20.04"): date(2025, 5, 31),
    ("ubuntu", "22.04"): date(2027, 6, 1),
    ("ubuntu", "22.10"): date(2023, 7, 20),
    ("ubuntu", "23.04"): date(2024, 1, 20),
    ("ubuntu", "23.10"): date(2024, 7, 12),
    ("ubuntu", "24.04"): date(2029, 5, 31),
    ("ubuntu", "24.10"): date(2025, 7, 10),
    ("ubuntu", "25.04"): date(2026, 1, 17),
    ("ubuntu", "25.10"): date(2026, 7, 1),
    ("ubuntu", "26.04"): date(2031, 5, 29),
    ("ubuntu", "26.10"): date(2027, 7, 1),
    ("debian", "9"): date(2022, 7, 1),
    ("debian", "10"): date(2024, 6, 30),
    ("debian", "11"): date(2026, 8, 31),
    ("debian", "12"): date(2028, 6, 30),
    ("debian", "13"): date(2030, 6, 30),
}


def end_of_life(os_id: str, version: str) -> date | None:
    """The end date, or None for a release that isn't in the table. Debian's point releases
    (12.5) share their major version's date."""
    key = version.split(".", 1)[0] if os_id == "debian" else version
    return END_OF_LIFE.get((os_id, key))
