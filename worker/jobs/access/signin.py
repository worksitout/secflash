"""Signs one test account in, in the browser the visit then uses. A login form: opens the login
page, finds the name and password fields (the admin's selectors first, then the usual markup),
fills them, submits and waits for the form to go away. A pasted session: puts its cookies in the
browser for the app's own address (the Authorization value is added per request by the guard).
A failure is told in fixed plain words: Playwright's own messages can quote what was typed, so
none of them is passed on.
Uses: playwright, core.host_block, app.services.test_accounts (Account),
worker.jobs.visit_block (as_data). Used by: worker.jobs.access.visit.
"""

import contextlib
from collections.abc import Callable
from typing import Any

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Locator, Page

from app.services.test_accounts import Account
from core.host_block import visit_block
from worker.jobs.visit_block import BODY_BYTES, as_data

LOAD_MS = 30_000
SETTLE_MS = 8_000
FORM_GONE_MS = 12_000
PASSWORD_FIELD = "input[type=password]"  # noqa: S105 (a CSS selector)
# Tried in order inside the form that holds the password field.
USER_FIELDS = (
    "input[type=email]",
    "input[autocomplete=username]",
    "input[autocomplete=email]",
    "input[name*=email i]",
    "input[name*=user i]",
    "input[name*=login i]",
    "input[id*=email i]",
    "input[id*=user i]",
    "input[id*=login i]",
    "input[type=text]",
    "input:not([type])",
)
SECOND_STEP = (
    "input[autocomplete=one-time-code], input[name*=otp i], input[name*=totp i], "
    "input[name*=verification i], input[id*=otp i]"
)


class SignInFailed(Exception):
    """Why an account couldn't sign in, in plain words without anything that was typed."""


class SignInBlocked(Exception):
    """The site's firewall answered the login page."""

    def __init__(self, block: dict[str, Any]) -> None:
        super().__init__("blocked")
        self.block = block


def _first_visible(page: Page, selector: str) -> Locator | None:
    try:
        found = page.locator(selector)
        for i in range(min(found.count(), 10)):
            if found.nth(i).is_visible():
                return found.nth(i)
    except PlaywrightError:
        return None
    return None


def _settle(page: Page) -> None:
    with contextlib.suppress(PlaywrightError):  # a page that keeps talking is still usable
        page.wait_for_load_state("networkidle", timeout=SETTLE_MS)


def _user_field(page: Page, account: Account) -> Locator | None:
    if account.user_selector:
        return _first_visible(page, account.user_selector)
    for selector in USER_FIELDS:
        found = _first_visible(page, f"form:has({PASSWORD_FIELD}) {selector}")
        if found is not None:
            return found
    return next((f for f in (_first_visible(page, s) for s in USER_FIELDS) if f), None)


def _open(page: Page, account: Account) -> None:
    try:
        resp = page.goto(account.login_url, wait_until="load", timeout=LOAD_MS)
    except PlaywrightError:
        raise SignInFailed("the login page didn't load") from None
    _settle(page)
    if resp is None:
        return
    try:
        scripts = page.evaluate("() => Array.from(document.scripts).map(s => s.src)")
        block = visit_block(resp.status, resp.all_headers(), resp.body()[:BODY_BYTES], scripts)
    except PlaywrightError:
        return
    if block is not None:
        raise SignInBlocked(as_data(block, account.login_url, resp.status))


def _with_form(page: Page, account: Account, signed_in: Callable[[], None]) -> None:
    _open(page, account)
    password = _first_visible(page, account.pass_selector or PASSWORD_FIELD)
    user = _user_field(page, account)
    if user is None:
        raise SignInFailed("no field for the login name was found on the login page")
    try:
        user.fill(account.username)
        if password is None:
            # A two-step form: the name first, the password on the next screen.
            user.press("Enter")
            page.wait_for_selector(
                account.pass_selector or PASSWORD_FIELD, state="visible", timeout=SETTLE_MS
            )
            password = _first_visible(page, account.pass_selector or PASSWORD_FIELD)
        if password is None:
            raise SignInFailed("no password field was found on the login page")
        password.fill(account.password)
        submit = _first_visible(page, account.submit_selector) if account.submit_selector else None
        if account.submit_selector and submit is None:
            raise SignInFailed("the submit button's selector matched nothing on the login page")
        if submit is not None:
            submit.click()
        else:
            password.press("Enter")
    except PlaywrightError:
        raise SignInFailed("the login form couldn't be filled in") from None
    try:
        page.wait_for_selector(PASSWORD_FIELD, state="hidden", timeout=FORM_GONE_MS)
    except PlaywrightError:
        raise SignInFailed(
            "the login form was still there after signing in (wrong name or password?)"
        ) from None
    signed_in()
    _settle(page)
    if _first_visible(page, SECOND_STEP) is not None:
        raise SignInFailed(
            "the app asked for a second step (a code); use an account without one, or paste "
            "a session"
        )


def sign_in(page: Page, account: Account, app_url: str, signed_in: Callable[[], None]) -> None:
    """Raises SignInFailed or SignInBlocked; returns with the browser signed in. signed_in is
    called the moment the login form is gone: from then on the visit only reads."""
    if account.method == "form":
        _with_form(page, account, signed_in)
        return
    pairs = account.cookie_pairs()
    if not pairs:
        return
    try:
        page.context.add_cookies([{"name": n, "value": v, "url": app_url + "/"} for n, v in pairs])
    except PlaywrightError:
        raise SignInFailed("the pasted cookie isn't one a browser accepts") from None
