"""The findings of the site content watch, one builder per signal: the check id, the severity, the
words and the short evidence (a title, a host, a share in percent; never page text). The words say
"looks like": the watch sees a page from outside and can't know who changed it.

Uses: core.findings. Used by: worker.jobs.site_watch (compare, run), app.services.site_watch.
"""

from core.findings import Category, FindingIn, Severity

SOURCE = "site_watch"
PREFIX = "sitewatch."
OFFSITE_FORM = "sitewatch.offsite_form"
NEW_FORM = "sitewatch.new_form"
NEW_SCRIPT_HOST = "sitewatch.new_script_host"
NOT_SAME_SITE = "sitewatch.not_same_site"
REDIRECTS_AWAY = "sitewatch.redirects_away"
DEFACED = "sitewatch.defaced"
BRAND_LOGIN = "sitewatch.brand_login"
FRAME = "sitewatch.frame"
META_REFRESH = "sitewatch.meta_refresh"
LISTED = "sitewatch.listed"

ASKS_FOR = {"password": "a password", "card": "card details"}
CLEAN_UP = (
    "If you didn't make this change: check the server for files you didn't put there, change "
    "the passwords and keys the app uses, and restore the site from a backup. If the change is "
    'yours, press "This change is ours".'
)


def _finding(
    check_id: str,
    severity: Severity,
    title: str,
    location: str,
    summary: str,
    evidence: dict[str, object],
    fix: str = CLEAN_UP,
) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=severity,
        title=title,
        location=location,
        summary=summary,
        evidence=evidence,
        fix=fix,
    )


def offsite_form(page: str, kind: str, host: str) -> FindingIn:
    return _finding(
        OFFSITE_FORM,
        Severity.critical,
        f"A new form sends {ASKS_FOR[kind]} to {host}",
        f"{page}#posts-to={host}",
        f"This page now has a form that asks for {ASKS_FOR[kind]} and sends it to {host}, which "
        "isn't this app's address. It wasn't there at the last look. This looks like a form "
        "someone added to collect what your visitors type.",
        {"page": page, "posts_to": host, "asks_for": kind},
    )


def new_form(page: str, kind: str) -> FindingIn:
    return _finding(
        NEW_FORM,
        Severity.medium,
        f"A new form asks for {ASKS_FOR[kind]}",
        f"{page}#asks-for={kind}",
        f"This page now has a form that asks for {ASKS_FOR[kind]}. No watched page of this app "
        "had one before. It posts to the app's own address.",
        {"page": page, "asks_for": kind},
    )


def new_script_host(page: str, host: str) -> FindingIn:
    return _finding(
        NEW_SCRIPT_HOST,
        Severity.medium,
        f"A script now loads from {host}",
        host,
        f"A watched page loads a script from {host}. No look and no scan saw a script from "
        "that host on this site before. A script someone slipped in can read what visitors type.",
        {"page": page, "host": host},
        "If you added it (a new tool, tag or plugin), mark it as expected and it stays quiet. "
        "If not: find what added it, remove it, and check the server for files you didn't put "
        "there.",
    )


def not_same_site(page: str, before: str, now: str, text: float, tags: float) -> FindingIn:
    return _finding(
        NOT_SAME_SITE,
        Severity.medium,
        "This page no longer looks like your site",
        page,
        "Since the last look the title changed, and most of the text and the layout changed "
        "with it. A new design can do that. So can someone who replaced the page.",
        {
            "page": page,
            "title_before": before,
            "title_now": now,
            "text_in_common": f"{round(text * 100)}%",
            "layout_in_common": f"{round(tags * 100)}%",
        },
    )


def redirects_away(page: str, before: str, now: str) -> FindingIn:
    return _finding(
        REDIRECTS_AWAY,
        Severity.medium,
        f"This page now sends visitors to {now}",
        page,
        f"The page used to answer at {before}. Now every visitor is sent on to {now}, which "
        "isn't this app's address. This looks like a redirect someone added.",
        {"page": page, "answered_at": before, "now_at": now},
        "If you didn't set this redirect: look at the web server's settings and .htaccess, the "
        "site's DNS and the hosting account, change their passwords, and restore from a backup. "
        'If the move is yours, press "This change is ours".',
    )


def defaced(page: str, words: str, title: str) -> FindingIn:
    return _finding(
        DEFACED,
        Severity.critical,
        f'The page now says "{words}" at the top',
        page,
        f'The title or top heading now has the words "{words}". They weren\'t there at the '
        "last look. This looks like a defaced page.",
        {"page": page, "words": words, "title": title},
    )


def brand_login(page: str, brands: list[str], title: str) -> FindingIn:
    named = " and ".join(brands)
    return _finding(
        BRAND_LOGIN,
        Severity.critical,
        f"This page now looks like a {named} sign-in page",
        page,
        f"The page names {named} at the top, asks for a password and doesn't say your app's "
        "name. It didn't at the last look. This looks like a phishing page placed on your site.",
        {"page": page, "names": named, "title": title},
    )


def frame(page: str, host: str) -> FindingIn:
    return _finding(
        FRAME,
        Severity.medium,
        f"The page is now a frame that shows {host}",
        page,
        f"The page has almost no content of its own and a frame as large as the window that "
        f"loads {host}. Visitors see that site under your address.",
        {"page": page, "frame_host": host},
    )


def meta_refresh(page: str, host: str) -> FindingIn:
    return _finding(
        META_REFRESH,
        Severity.medium,
        f"The page now forwards visitors to {host}",
        page,
        f"The page has a refresh tag that sends the browser on to {host}, which isn't this "
        "app's address. It wasn't there at the last look.",
        {"page": page, "sends_to": host},
    )


def listed(host: str, list_name: str, read_at: str) -> FindingIn:
    return _finding(
        LISTED,
        Severity.critical,
        f"{host} is on a list of malware addresses",
        host,
        f"{host} is on the {list_name} list, which names hosts seen serving malware or "
        "phishing pages. Browsers and mail filters use lists like it to warn people away.",
        {"host": host, "list": list_name, "list_read": read_at},
        "Check the server for files you didn't put there, change the passwords and keys the "
        "app uses, and restore the site from a backup. When the site is clean, ask the list to "
        "take the address off.",
    )
