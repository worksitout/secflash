"""Finds a consent banner's reject and accept buttons and clicks one. In order: the selectors an
admin set for the app, the documented button markup of known consent tools, then common button
words in several languages. Only a plain button is clicked: never one that submits a form, never
a link that leads somewhere, and a click that leaves the page is reported as no click.
The IAB TCF API (__tcfapi "ping") is read as evidence of a consent tool; it has no accept or
reject command of its own.
Uses: playwright. Used by: worker.jobs.consent_visit.
"""

from dataclasses import dataclass
from typing import Any

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Frame, Locator, Page

BANNER_WAIT_MS = 3_000
POLL_MS = 500
MAX_FRAMES = 6
MAX_WORDS = 40  # longer texts are sentences, not buttons


@dataclass(frozen=True)
class ConsentTool:
    """One consent tool's banner buttons, from the page named in `docs`."""

    name: str
    reject: str
    accept: str
    docs: str


CONSENT_TOOLS: tuple[ConsentTool, ...] = (
    ConsentTool(
        "OneTrust",
        "#onetrust-reject-all-handler",
        "#onetrust-accept-btn-handler",
        "https://developer.onetrust.com/onetrust/docs/common-custom-css",
    ),
    ConsentTool(
        "Cookiebot",
        "#CybotCookiebotDialogBodyButtonDecline",
        "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll, "
        "#CybotCookiebotDialogBodyButtonAccept",
        "https://support.cookiebot.com/hc/en-us/articles/360003921454",
    ),
    ConsentTool(
        "CookieYes",
        ".cky-btn-reject",
        ".cky-btn-accept",
        "https://www.cookieyes.com/documentation/change-the-order-of-buttons/",
    ),
    ConsentTool(
        "Complianz",
        ".cmplz-deny",
        ".cmplz-accept",
        "https://complianz.io/update-manual-for-complianz-6-0/",
    ),
    ConsentTool(
        "Osano",
        ".osano-cm-button--type_denyAll, .osano-cm-button--type_deny",
        ".osano-cm-button--type_accept",
        "https://docs.osano.com/en-US/osano/article/AtKrEIoX-common-css-changes",
    ),
    ConsentTool(
        "Klaro",
        ".cn-decline",
        ".cm-btn-success",
        "https://github.com/klaro-org/klaro-js (src/components/consent-notice.jsx)",
    ),
    ConsentTool(
        "CookieConsent",
        '[data-cc="accept-necessary"], #cc-main [data-role="necessary"]',
        '[data-cc="accept-all"], #cc-main [data-role="all"]',
        "https://cookieconsent.orestbida.com/advanced/custom-attribute.html",
    ),
)

# Whole button texts, lower-cased: English, German, French, Spanish, Italian, Dutch, Portuguese,
# Polish, Swedish, Danish.
REJECT_WORDS = frozenset(
    {
        "reject", "reject all", "reject all cookies", "decline", "decline all", "deny",
        "deny all", "refuse", "refuse all", "only necessary", "necessary only",
        "only essential", "essential only", "use necessary cookies only",
        "ablehnen", "alle ablehnen", "nur notwendige", "nur erforderliche",
        "refuser", "tout refuser", "refuser tout", "continuer sans accepter",
        "rechazar", "rechazar todo", "rechazar todas", "solo necesarias",
        "rifiuta", "rifiuta tutto", "rifiuta tutti", "solo necessari",
        "weigeren", "alles weigeren", "alleen noodzakelijk",
        "rejeitar", "rejeitar tudo", "recusar", "recusar tudo",
        "odrzuć", "odrzuć wszystkie", "avvisa", "avvisa alla", "afvis", "afvis alle",
    }
)  # fmt: skip
ACCEPT_WORDS = frozenset(
    {
        "accept", "accept all", "accept all cookies", "accept cookies", "allow all",
        "allow all cookies", "agree", "i agree", "i accept", "allow", "got it", "ok",
        "akzeptieren", "alle akzeptieren", "zustimmen", "alle zulassen", "einverstanden",
        "accepter", "tout accepter", "accepter tout", "j'accepte",
        "aceptar", "aceptar todo", "aceptar todas", "acepto",
        "accetta", "accetta tutto", "accetta tutti", "accetto",
        "accepteren", "alles accepteren", "akkoord",
        "aceitar", "aceitar tudo", "aceitar todos", "concordo",
        "akceptuj", "akceptuj wszystkie", "zgadzam się",
        "acceptera", "acceptera alla", "godkänn alla", "accepter alle", "tillad alle",
    }
)  # fmt: skip

# The texts of everything that is a plain, visible button: not a submit button inside a form, not
# a link that goes anywhere.
PLAIN_JS = """(el) => {
  if (el.tagName === 'A') {
    const href = el.getAttribute('href') || ''
    return href === '' || href.startsWith('#') || href.startsWith('javascript:')
  }
  return !(el.form && (el.getAttribute('type') || 'submit') === 'submit')
}"""
BUTTON_TAGS = 'button, [role="button"], a, input[type="button"]'
BUTTONS_JS = (
    "(tags) => { const plain = "
    + PLAIN_JS
    + """
  const out = []
  document.querySelectorAll(tags).forEach((el, i) => {
    const shown = el.offsetParent !== null || el.getClientRects().length > 0
    out.push({ i, ok: shown && plain(el), text: (el.innerText || el.value || '').trim() })
  })
  return out
}"""
)
TCF_JS = """() => new Promise((done) => {
  if (typeof window.__tcfapi !== 'function') return done(null)
  setTimeout(() => done({}), 1000)
  try { window.__tcfapi('ping', 2, (p) => done({ cmp_id: (p || {}).cmpId || null })) }
  catch (e) { done({}) }
})"""


@dataclass
class Banner:
    how: str  # "selector" (the admin's), "tool" or "words"
    tool: str  # the consent tool's name, "" otherwise
    reject: Locator | None
    accept: Locator | None


def _usable(locator: Locator) -> Locator | None:
    """The first visible match that is a plain button, or None."""
    try:
        for i in range(min(locator.count(), 5)):
            one = locator.nth(i)
            if one.is_visible() and one.evaluate(PLAIN_JS):
                return one
    except PlaywrightError:
        pass
    return None


def _by_words(frame: Frame, words: frozenset[str]) -> Locator | None:
    try:
        buttons = frame.evaluate(BUTTONS_JS, BUTTON_TAGS)
    except PlaywrightError:
        return None
    for b in buttons:
        text = " ".join(str(b["text"]).lower().split())
        if b["ok"] and len(text) <= MAX_WORDS and text in words:
            return frame.locator(BUTTON_TAGS).nth(b["i"])
    return None


def _look(page: Page, reject_selector: str, accept_selector: str) -> Banner | None:
    frames = page.frames[:MAX_FRAMES]
    if reject_selector or accept_selector:
        for frame in frames:
            reject = _usable(frame.locator(reject_selector)) if reject_selector else None
            accept = _usable(frame.locator(accept_selector)) if accept_selector else None
            if reject or accept:
                return Banner("selector", "", reject, accept)
    for frame in frames:
        for tool in CONSENT_TOOLS:
            reject = _usable(frame.locator(tool.reject))
            accept = _usable(frame.locator(tool.accept))
            if reject or accept:
                return Banner("tool", tool.name, reject, accept)
    for frame in frames:
        reject, accept = _by_words(frame, REJECT_WORDS), _by_words(frame, ACCEPT_WORDS)
        if reject or accept:
            return Banner("words", "", reject, accept)
    return None


def find_banner(page: Page, reject_selector: str = "", accept_selector: str = "") -> Banner | None:
    """Waits a moment for a banner to show (most are drawn by a script after load)."""
    waited = 0
    while True:
        banner = _look(page, reject_selector, accept_selector)
        if banner is not None or waited >= BANNER_WAIT_MS:
            return banner
        page.wait_for_timeout(POLL_MS)
        waited += POLL_MS


def click(page: Page, button: Locator) -> bool:
    """Clicks the button. False when the click failed or took the browser to another page."""
    before = page.url.split("#", 1)[0]
    try:
        button.click(timeout=3_000, no_wait_after=True)
        page.wait_for_timeout(1_000)
    except PlaywrightError:
        return False
    return page.url.split("#", 1)[0] == before


def tcf(page: Page) -> dict[str, Any] | None:
    """None without the IAB TCF API on the page; else its ping answer's consent tool ID."""
    try:
        found = page.evaluate(TCF_JS)
    except PlaywrightError:
        return None
    return found if isinstance(found, dict) else None
