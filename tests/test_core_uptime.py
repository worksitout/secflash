"""Tests for core.uptime: every app is checked every minute unless another timing was saved, a
saved timing stays inside the limits, and the Gatus config uses the same rule.

Uses: core.uptime, worker.jobs.uptime (build_config). Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

from app.models import App
from app.services.projects import default_project
from core.uptime import (
    CHOICES,
    MAX_MINUTES,
    MIN_MINUTES,
    check_every,
    check_interval,
    has_domain,
)
from worker.jobs.uptime import build_config


def test_every_minute_by_default() -> None:
    assert check_interval() == "1m"
    assert check_every() == "every minute"


@pytest.mark.parametrize(
    ("saved", "interval", "words"),
    [
        (None, "1m", "every minute"),
        (0, "30s", "every 30 seconds"),
        (1, "1m", "every minute"),
        (5, "5m", "every 5 minutes"),
        (15, "15m", "every 15 minutes"),
        (-3, "30s", "every 30 seconds"),
        (99, "30m", "every 30 minutes"),
    ],
)
def test_a_saved_timing_still_applies_inside_the_limits(
    saved: int | None, interval: str, words: str
) -> None:
    assert check_interval(saved) == interval
    assert check_every(saved) == words


@pytest.mark.parametrize(
    ("host", "named"),
    [
        ("shop.example", True),
        ("sub.shop.co.uk", True),
        ("203.0.113.7", False),
        ("localhost", False),
    ],
)
def test_only_a_domain_name_has_a_domain_to_read(host: str, named: bool) -> None:
    assert has_domain(host) == named


def test_the_choices_fit_the_limits() -> None:
    assert (min(CHOICES), max(CHOICES)) == (MIN_MINUTES, MAX_MINUTES)


def test_gatus_config_uses_the_same_rule(db: Session) -> None:
    pid = default_project(db).id
    named = App(project_id=pid, name="a", url="https://a.example", host="a.example")
    by_ip = App(project_id=pid, name="b", url="http://203.0.113.7", host="203.0.113.7")
    db.add_all([named, by_ip])
    db.commit()
    eps = {e["name"]: e for e in build_config([named, by_ip], check_dns=False)["endpoints"]}
    assert eps[f"app-{named.id}"]["interval"] == "1m"
    assert eps[f"app-{by_ip.id}"]["interval"] == "1m"
