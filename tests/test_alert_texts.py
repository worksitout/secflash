"""The alert texts registry, without a database: every alert kind has its words, the defaults read
as the alerts did before the registry (the old f-strings are copied here), and filling and
checking an admin's text is safe (known placeholders only, required ones kept, braces escaped,
values never read as a template).

Uses: app.services (alert_texts, alert_text_defaults, alerts, alert_followup), worker.jobs
(heartbeats, server.watch_rules). Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from app.services import alert_followup as followup
from app.services import alert_texts as at
from app.services.alert_text_defaults import ENTRIES
from app.services.alerts import ALL_KINDS, DRILL, REMINDER
from worker.jobs import heartbeats
from worker.jobs.server import watch_rules

D = at.DEFAULTS
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


# --- the registry covers everything -----------------------------------------------------------


def test_every_alert_kind_has_its_words() -> None:
    kinds = {e.kind for e in ENTRIES}
    missing = (set(ALL_KINDS) | {"test", DRILL, REMINDER, "repeat"}) - kinds
    assert not missing, f"alert kinds with no entry in alert_text_defaults: {missing}"
    assert kinds - set(ALL_KINDS) == {"test", DRILL, REMINDER, "repeat"}


def test_entries_are_unique_and_their_defaults_pass_their_own_checks() -> None:
    ids = [e.id for e in ENTRIES]
    assert len(ids) == len(set(ids))
    for e in ENTRIES:
        assert at._problem(e, e.title, e.message) == "", e.id
        used = set(at.placeholders(e.title) + at.placeholders(e.message))
        assert used == set(e.sample), f"{e.id}: placeholders and samples differ"
        assert e.name and len(e.title) <= at.TITLE_MAX


def test_the_message_count_the_tab_shows() -> None:
    assert len(ENTRIES) == 63


# --- defaults read as before -------------------------------------------------------------------


def test_issue_alerts_read_as_before() -> None:
    for kind in ("app_down", "new_leak", "site_hijack", "ssl_expiring", "domain_expiring"):
        assert D.render(kind, app="shop", issue="Bad", details="Fix it.") == (
            "shop: Bad",
            "Fix it.",
        )
        assert D.render(kind, app="shop", issue="Bad", details="") == ("shop: Bad", "")
    assert D.render("new_script", app="a", issue="b", details="") == ("a: b", "")
    for kind in ("app_down", "site_hijack"):
        assert D.render(kind, "came_back", app="shop", issue="Bad", details="x") == (
            "shop: Bad (came back)",
            "x",
        )
    assert D.render("issue_came_back", "one", app="shop", issue="Bad", details="x") == (
        "shop: Bad (came back)",
        "x",
    )
    assert D.render("issue_came_back", "many", app="shop", count=3, issues="a; b") == (
        "shop: 3 issues came back",
        "a; b",
    )
    assert D.render("issue_worse", app="shop", issue="Bad", details="") == (
        "shop: Bad is now critical",
        "",
    )
    assert D.render("app_up", app="shop") == ("shop is back up", "")
    assert D.render("score_dropped", app="shop", drops="Security 90 to 70") == (
        "shop: score dropped",
        "Security 90 to 70",
    )


@pytest.mark.parametrize("severity", ["critical", "medium"])
def test_grouped_new_issues_read_as_before(severity: str) -> None:
    kind = f"new_{severity}"
    for found in (["A"], ["A", "B", "C"]):
        n = len(found)
        old_title = f"shop: {n} new {severity} issue{'s' if n > 1 else ''}"
        old_message = "; ".join(found[:5])
        got = D.render(
            kind,
            "one" if n == 1 else "many",
            app="shop",
            count=n,
            issue=found[0],
            issues="; ".join(found[:5]),
        )
        assert got == (old_title, old_message)


def test_uptime_and_server_alerts_read_as_before() -> None:
    assert D.render("server_down", server="box", host="1.2.3.4") == (
        "box is down",
        "1.2.3.4 stopped answering.",
    )
    assert D.render("server_up", server="box", host="1.2.3.4") == ("box is back up", "")
    assert D.render("app_slow", app="shop", checks=3, limit=2000, times="2100, 2200, 2300") == (
        "shop: slow to answer",
        "The last 3 checks each took over 2000 ms: 2100, 2200, 2300 ms. "
        "The app still answers, so this is not counted as down.",
    )
    for new in (["x"], ["x", "y"]):
        n = len(new)
        assert D.render(
            "server_new_issue",
            "one" if n == 1 else "many",
            server="box",
            count=n,
            issue=new[0],
            issues="; ".join(new),
        ) == (f"box: {n} new server issue{'s' if n > 1 else ''}", "; ".join(new))
        assert D.render(
            "cloud_new_issue",
            "one" if n == 1 else "many",
            account="Hetzner",
            count=n,
            issue=new[0],
            issues="; ".join(new),
        ) == (f"Hetzner: {n} new issue{'s' if n != 1 else ''}", "; ".join(new))
    assert D.render("server_health", "problem", server="box", problem="Disk full", details="d") == (
        "box: Disk full",
        "d",
    )
    assert D.render(
        "server_health", "cpu", server="box", load="93% for 15 minutes", details="d"
    ) == (
        "CPU load on box: 93% for 15 minutes",
        "d",
    )
    assert D.render("server_health", "oom", server="box") == (
        "box: the kernel killed a process for lack of memory",
        "More kills in the next day won't alert again.",
    )


def test_changes_and_detections_read_as_before() -> None:
    lines = "A. Was: 1. Now: 2.\nB. Was: 3. Now: 4."
    assert D.render("app_changed", "one", app="shop", count=1, change="A", details="x") == (
        "shop: A",
        "x",
    )
    assert D.render("app_changed", "many", app="shop", count=2, change="A", details=lines) == (
        "shop: 2 changes, the first: A",
        lines,
    )
    assert D.render("cloud_changed", "many", account="Vercel", count=2, change="A", details=lines)[
        0
    ] == ("Vercel: 2 changes, the first: A")
    assert D.render("detection", "one", server="box", detection="New key", details="d") == (
        "box: New key",
        "d",
    )
    assert D.render("detection", "many", server="box", count=4, rule="New port", details="d") == (
        "box: 4 detections, New port",
        "d",
    )
    assert D.render(
        "detection", "malware_one", server="box", rule="Web shell", family="PHP", details="d"
    ) == ("box: Web shell: PHP", "d")
    assert D.render("detection", "malware_many", server="box", count=3, details="d") == (
        "box: 3 files match malware rules",
        "d",
    )
    assert D.render("new_subdomain", domain="shop.example", names="a\nb") == (
        "shop.example: new subdomains",
        "a\nb",
    )


def test_threats_read_as_before() -> None:
    fix = "npm install next@15.2.3"
    for exploited in (True, False):
        why = "Exploited in the wild. " if exploited else ""
        got = D.render(
            "threat_affects_you",
            "one_urgent",
            where="shop",
            package="next",
            version="15.1",
            advisory="CVE-1",
            exploited="Exploited in the wild." if exploited else "",
            advisory_title="Bypass",
            fix=fix,
        )
        assert got == ("shop: next 15.1 is affected by CVE-1", f"{why}Bypass. {fix}")
    assert D.render(
        "threat_affects_you",
        "one_other",
        where="shop",
        package="lodash",
        version="4",
        advisory="CVE-2",
        advisory_title="Pollution",
        fix="update",
    ) == ("shop: new hole in lodash 4 (CVE-2)", "Pollution. update")
    common: dict[str, Any] = {"count": 4, "where": "2 apps", "packages": "a, b and 1 more"}
    adv = "CVE-1 (a), CVE-2 (b) and 2 more"
    assert D.render(
        "threat_affects_you", "many_exploited", exploited_count=1, advisories=adv, **common
    ) == (
        "4 new advisories affect 2 apps, 1 exploited in the wild: a, b and 1 more",
        f"Worst first: {adv}.",
    )
    assert D.render("threat_affects_you", "many_critical", advisories=adv, **common) == (
        "4 new advisories affect 2 apps: a, b and 1 more",
        f"Worst first: {adv}.",
    )
    assert D.render("threat_affects_you", "many_other", advisories=adv, **common)[0] == (
        "4 new holes affect 2 apps: a, b and 1 more"
    )


def test_secflash_and_image_alerts_read_as_before() -> None:
    assert D.render("mcp_approval", agent="Laptop", tool="approve_app") == (
        "Laptop asks to run approve_app",
        "It waits for your OK in SecFlash, which shows exactly what will run. It expires in "
        "24 hours if no one answers.",
    )
    assert D.render("github_sync_paused", "issues", app="shop", repo="me/shop") == (
        "GitHub issues paused for shop",
        "me/shop is public now, so new GitHub issues there would show this app's weak spots "
        "to anyone. Nothing more is opened or changed until it is private again. "
        "Check the issues SecFlash already opened there.",
    )
    assert D.render("github_sync_paused", "reviews", app="shop", repo="me/shop")[0] == (
        "Pull request reviews paused for shop"
    )
    pin = "Nothing updates by itself: bump the pin (tag and digest) when it suits you."
    assert D.render(
        "image_update", "new", image="pg", tag="17.3", in_use="SecFlash runs 17.2."
    ) == (
        "Newer image: pg 17.3",
        f"SecFlash runs 17.2. {pin}",
    )
    assert D.render("image_update", "new", image="pg", tag="17.3", in_use="") == (
        "Newer image: pg 17.3",
        pin,
    )
    assert D.render("image_update", "rebuild", image="pg", tag="17.2") == (
        "New build of pg:17.2",
        pin,
    )


def test_tests_and_reminders_read_as_before() -> None:
    plain = ("Test alert", "If you can read this, alerts reach you.")
    assert D.render("test") == plain
    assert D.render(DRILL) == plain
    assert D.render("test", "mcp", agent="Laptop") == (
        "Test alert",
        "Sent over MCP by Laptop. If you can read this, alerts reach you.",
    )
    assert followup.reminder_text("shop", [("Leaked key", 5)]) == (
        "Still open after 5 days: Leaked key",
        "shop",
    )
    assert D.render("repeat", title="shop: down", ago="4 hours") == (
        "Repeat: shop: down",
        "Sent 4 hours ago and not opened.",
    )


def _hb(**kw: Any) -> Any:
    base = {
        "name": "Backup",
        "grace_minutes": 60,
        "every_minutes": 1440,
        "last_fail_at": None,
        "last_start_at": None,
        "last_ping_at": None,
    }
    return SimpleNamespace(**{**base, **kw})


def test_heartbeat_texts_read_as_before() -> None:
    at_ = NOW - timedelta(hours=3)
    when = at_.strftime("%Y-%m-%d %H:%M UTC")
    failed = heartbeats._missed_text(
        D, _hb(last_fail_at=at_), SimpleNamespace(reason="failed"), NOW
    )
    assert failed == ("Backup: reported a failure", f"It called its fail address at {when}.")
    unfinished = heartbeats._missed_text(
        D, _hb(last_start_at=at_), SimpleNamespace(reason="unfinished"), NOW
    )
    assert unfinished == (
        "Backup: started but did not finish",
        f"It called its start address at {when} and sent no success ping within the 1 hour of "
        "grace.",
    )
    late = heartbeats._missed_text(D, _hb(last_ping_at=at_), SimpleNamespace(reason="late"), NOW)
    assert late == (
        "Backup: no ping on time",
        "A ping is expected every 1 day, with 1 hour of grace. The last one came 3 hours ago.",
    )
    never = heartbeats._missed_text(D, _hb(), SimpleNamespace(reason="late"), NOW)
    assert never[1] == "A ping is expected every 1 day, with 1 hour of grace."


def _watch_text(problem: watch_rules.Problem) -> tuple[str, str]:
    return D.render(problem.kind, problem.text, server="box", **problem.facts)


def test_server_watch_texts_read_as_before() -> None:
    fix = "Install them: sudo apt update && sudo apt upgrade"
    for count, shown, title, message in (
        (
            1,
            ["openssl"],
            "box: 1 security update waiting, the oldest for 9 days",
            f"openssl. {fix}",
        ),
        (3, ["a", "b"], "box: 3 security updates waiting, the oldest for 9 days", f"a, b. {fix}"),
        (2, [], "box: 2 security updates waiting, the oldest for 9 days", fix),
    ):
        p = watch_rules.Problem(
            "updates_waiting",
            "updates_waiting",
            "server_updates",
            "medium",
            "updates_waiting_one" if count == 1 else "updates_waiting",
            {
                "count": str(count),
                "age": "9 days",
                "packages": ", ".join(shown) + "." if shown else "",
            },
        )
        assert _watch_text(p) == (title, message)
    off = watch_rules.Problem(
        "u", "u", "server_updates", "critical", "updates_off", {"details": "Off."}
    )
    assert _watch_text(off) == (
        "box: automatic security updates were turned off",
        "Off. They were on at an earlier look. How to turn them back on is under Harden your "
        "setup on the Server page.",
    )
    old = watch_rules.Problem("b", "b", "backup_stale", "medium", "backup_old", {"age": "3 days"})
    assert _watch_text(old) == (
        "box: the last good backup is 3 days old",
        "The nightly run is failing or off. Check: journalctl -u secflash-backup",
    )


# --- an admin's own text -----------------------------------------------------------------------


def _own(entry_id: str, title: str | None = None, message: str | None = None) -> at.Texts:
    own = {}
    if title is not None:
        own["title"] = title
    if message is not None:
        own["message"] = message
    return at.Texts({entry_id: own})


def test_own_text_replaces_the_default_and_keeps_the_other_field() -> None:
    words = _own("app_up", title="UP AGAIN: {app}")
    assert words.render("app_up", app="shop") == ("UP AGAIN: shop", "")
    words = _own("server_down", message="Host {host} is quiet.")
    assert words.render("server_down", server="box", host="h") == (
        "box is down",
        "Host h is quiet.",
    )


def test_a_value_is_never_read_as_a_template() -> None:
    words = _own("app_up", title="{app} is up")
    assert words.render("app_up", app="{app} {{x}} {__class__}") == (
        "{app} {{x}} {__class__} is up",
        "",
    )


def test_doubled_braces_write_a_brace() -> None:
    words = _own("app_up", title="{{ok}} {app} }}")
    assert words.render("app_up", app="shop") == ("{ok} shop }", "")


def test_saved_text_that_no_longer_fits_falls_back_to_the_default() -> None:
    assert _own("app_up", title="{gone} up").render("app_up", app="shop") == ("shop is back up", "")
    assert _own("app_up", title="up").render("app_up", app="shop") == ("shop is back up", "")


@pytest.mark.parametrize(
    ("title", "message", "says"),
    [
        ("{app} {nope}", "", "Unknown placeholder {nope}"),
        ("{app.__class__}", "", "Unknown placeholder {app.__class__}"),
        ("{app[0]}", "", "Unknown placeholder {app[0]}"),
        ("{app!r}", "", "Unknown placeholder {app!r}"),
        ("Back up", "", "{app} must stay in the title or the message."),
        ("{app} {", "", "A single { can't be saved"),
        ("{app} }", "", "A single } can't be saved"),
        ("x" * 151 + "{app}", "", "the most is 150"),
        ("{app}", "y" * 1001, "the most is 1000"),
        ("{app}\nBcc: x", "", "one line"),
        ("{app}", "bell \x07", "control character"),
        ("   ", "{app}", "can't be empty"),
    ],
)
def test_bad_text_is_refused_in_words(title: str, message: str, says: str) -> None:
    problem = at._problem(at.BY_ID["app_up"], title, message)
    assert says in problem


def test_the_required_placeholder_may_sit_in_the_message() -> None:
    assert at._problem(at.BY_ID["app_up"], "Back up", "{app} answers again.") == ""


def test_the_repeat_note_can_be_emptied_and_keeps_the_link() -> None:
    from worker.jobs.channels import Message
    from worker.jobs.followup import repeat_message

    msg = Message("shop is down", "app_down", "shop is down\n\nhttps://x/issues/1", {}, "critical")
    alert = SimpleNamespace(sent_at=NOW - timedelta(hours=4), at=NOW, resends=0)
    out = repeat_message(msg, alert, NOW, _own("repeat", message=""))  # type: ignore[arg-type]
    assert out.title == "Repeat: shop is down"
    assert out.body == msg.body
