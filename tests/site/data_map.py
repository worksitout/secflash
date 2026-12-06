"""The fake test site's pages for the visitor data map: a tag that loads a second script which
sends a known email (plain, URL-encoded, Base64, hashed), a visitor ID cookie that travels to a
third party, a page address with a user ID in it, and consent banners (a known tool's markup,
plain button words, a custom one, none). The tag reads the choice from the dm_consent cookie.
Uses: the standard library only. Used by: tests.site.server.
"""

import base64
import hashlib
from urllib.parse import quote

# The test account's email as an admin would type it; ad pixels trim and lower-case before hashing.
EMAIL = "Canary.User@secflash.test"
_NORMAL = EMAIL.strip().lower().encode()
_HEX = {form: hashlib.new(form, _NORMAL).hexdigest() for form in ("sha256", "sha1", "md5")}
_BASE64 = base64.b64encode(EMAIL.encode()).decode()
VISITOR_ID = "vid-7f3a9c2e51b04d68"
ACCOUNT_PAGE = "/dm/account/48213"

# Sends on every load, whatever the choice. After "yes" (cookie or the banner's event) it loads the
# second script. `?leak=1` on its address loads the second script at once (the no-banner page).
TAG_JS = f"""(function () {{
  var me = document.currentScript.src, origin = new URL(me).origin
  document.cookie = "_dm_vid={VISITOR_ID}; path=/"
  var said = (document.cookie.match(/dm_consent=(\\w+)/) || [])[1] || ""
  new Image().src = origin + "/dm/collect?ev=pageview&said=" + said +
    "&vid={VISITOR_ID}&dl=" + encodeURIComponent(location.href)
  function pixel() {{
    var s = document.createElement("script")
    s.src = origin + "/dm/pixel.js"
    document.head.appendChild(s)
  }}
  if (said === "yes" || /leak=1/.test(me)) pixel()
  window.addEventListener("dm-consent", function (e) {{ if (e.detail === "yes") pixel() }})
}})()
"""

# The second script: the email hashed three ways in the address, then encoded in a POST body.
PIXEL_JS = f"""(function () {{
  var origin = new URL(document.currentScript.src).origin
  new Image().src = origin + "/dm/px?em={_HEX["sha256"]}" +
    "&m5={_HEX["md5"]}&s1={_HEX["sha1"]}"
  fetch(origin + "/dm/px?u={quote(EMAIL, safe="")}", {{ mode: "no-cors" }})
  fetch(origin + "/dm/px", {{
    method: "POST", mode: "no-cors",
    body: JSON.stringify({{ who: "{_BASE64}", plain: "{EMAIL}" }}),
  }})
}})()
"""

_CHOICE_JS = """<script>
function dmChoose(v) {
  document.cookie = "dm_consent=" + v + "; path=/"
  document.getElementById("BANNER").remove()
  window.dispatchEvent(new CustomEvent("dm-consent", { detail: v }))
}
if (/dm_consent=/.test(document.cookie)) document.getElementById("BANNER").remove()
</script>"""


def _banner(banner_id: str, no_attr: str, no_text: str, yes_attr: str, yes_text: str) -> str:
    return (
        f'<div id="{banner_id}"><p>We use cookies.</p>'
        f"<button {no_attr} onclick=\"dmChoose('no')\">{no_text}</button>"
        f"<button {yes_attr} onclick=\"dmChoose('yes')\">{yes_text}</button></div>"
        + _CHOICE_JS.replace("BANNER", banner_id)
    )


# The button words on the first and third banner match no word list, so only the tool's markup
# (first) or the admin's own selectors (third) can find them.
BANNERS = {
    "/dm/shop": _banner(
        "onetrust-banner-sdk",
        'id="onetrust-reject-all-handler"',
        "Nope",
        'id="onetrust-accept-btn-handler"',
        "Fine",
    ),
    "/dm/words": _banner("cookie-bar", "", "Alle ablehnen", "", "Alle akzeptieren"),
    "/dm/custom": _banner("my-cookies", 'id="no-thanks"', "Nope", 'id="ok-go"', "Fine"),
    "/dm/plain": "",
    ACCOUNT_PAGE: "",
}


def page(path: str, third_party_origin: str) -> bytes | None:
    """The HTML of one data-map page, or None when the path isn't one."""
    if path not in BANNERS:
        return None
    leak = "?leak=1" if path in ("/dm/plain", ACCOUNT_PAGE) else ""
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Data map</title>"
        f'<script src="{third_party_origin}/dm/tag.js{leak}"></script></head>'
        f"<body><h1>Data map</h1>{BANNERS[path]}</body></html>"
    ).encode()


def third_party(path: str) -> tuple[str, bytes] | None:
    """What the outside company's server answers: the two scripts and an empty collector."""
    if path == "/dm/tag.js":
        return "application/javascript", TAG_JS.encode()
    if path == "/dm/pixel.js":
        return "application/javascript", PIXEL_JS.encode()
    if path in ("/dm/collect", "/dm/px"):
        return "text/plain", b""
    return None
