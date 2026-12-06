"""Tests for the country lookup: no database means "unknown" (the map still works), and a failed
download keeps whatever was there and waits a day before the next try.

Uses: worker.jobs.geo, respx. Used by: pytest.
"""

import httpx
import respx

from worker.jobs import geo


def test_no_database_means_unknown() -> None:
    assert not geo.db_path().exists()  # each test has its own empty data folder
    assert geo.country("8.8.8.8") is None


@respx.mock
def test_failed_download_keeps_going() -> None:
    respx.get(url__regex=r"https://download\.db-ip\.com/.*").mock(return_value=httpx.Response(404))
    assert geo.refresh_geo_db() is False
    assert not geo.db_path().exists()


def test_eu_list() -> None:
    assert {"DE", "FR", "HR", "ES", "NO"} <= geo.EU_EEA
    assert "US" not in geo.EU_EEA and "GB" not in geo.EU_EEA and "CH" not in geo.EU_EEA


@respx.mock
def test_failed_download_waits_a_day() -> None:
    route = respx.get(url__regex=r"https://download\.db-ip\.com/.*").mock(
        return_value=httpx.Response(500)
    )
    now = 1_800_000_000.0
    assert geo.refresh_geo_db(now=now) is False
    tries = route.call_count
    assert tries > 0
    # Housekeeping runs again 30 s later: no new download.
    assert geo.refresh_geo_db(now=now + 30) is False
    assert route.call_count == tries
    # A day later it tries again.
    assert geo.refresh_geo_db(now=now + geo.RETRY_AFTER + 1) is False
    assert route.call_count > tries
