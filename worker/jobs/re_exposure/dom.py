"""DOM exposure: what the rendered page itself hands a reader, beyond its JavaScript. Reads page
state in every format frameworks use (__NEXT_DATA__, App Router flight data, Nuxt 2/3, Inertia,
Livewire, Astro, SvelteKit, Drupal, Ember, Blazor, Redux/Apollo and other window globals), keys in
comments, attributes and <head> tags, hidden fields the server might trust, client-side
ViewState, comments, admin links hidden with CSS, and the generator tag.
The page visit summarises each page here (names, kinds, counts and masked keys, never values:
rule 18); re_static turns the summaries into findings (.dom_findings). Only sensitive-looking
content is reported, not mere presence: every Next.js page has __NEXT_DATA__.
Uses: .decode, .state, .leaks, .script_text (internal_hosts, is_private_path). Used by:
worker.jobs.page_visit, worker.jobs.re_exposure.static.
"""

import contextlib
import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from worker.jobs.re_exposure import decode, leaks, suspicious
from worker.jobs.re_exposure.script_text import internal_hosts, is_private_path
from worker.jobs.re_exposure.state import MAX_STATE, scan_value

MAX_HTML = 2_000_000
MAX_LIST = 20
MAX_BLOBS = 60

# Run in the page after load: state kept on window, and links or buttons hidden from view that
# point somewhere private or say admin/debug. Only the path and the matched word come back.
DOM_JS = """() => {
  const names = ['__INITIAL_STATE__', '__PRELOADED_STATE__', '__APOLLO_STATE__', '__NUXT__',
    '__remixContext', '__APP_STATE__', '__STATE__', '__REDUX_STATE__', '__INITIAL_DATA__',
    '__RELAY_STORE__', '__RELAY_BOOTSTRAP__', '__URQL_DATA__', '__REACT_QUERY_STATE__',
    '__reactRouterContext', '_$HY', '__FLAGS__', '__st', 'Shopify', 'wpApiSettings',
    'drupalSettings', '__SERVER_DATA__']
  const globals = {}
  for (const n of names) {
    try {
      if (window[n] !== undefined) globals[n] = JSON.stringify(window[n]).slice(0, 1000000)
    } catch (e) {}
  }
  const words = /\\b(admin|administrator|debug|staff only|internal|backoffice)\\b/i
  const hidden = []
  for (const el of document.querySelectorAll('a[href], form[action], button')) {
    if (hidden.length >= 40) break
    const s = getComputedStyle(el)
    const gone = s.display === 'none' || s.visibility === 'hidden' ||
      el.closest('[hidden], [aria-hidden="true"]') !== null ||
      (el.offsetParent === null && s.position !== 'fixed')
    if (!gone) continue
    const target = el.getAttribute('href') || el.getAttribute('action') || ''
    const m = (el.textContent || '').match(words)
    const word = m ? m[1].toLowerCase() : ''
    if (target || m) hidden.push({ target: target.slice(0, 200), word })
  }
  return { globals, hidden }
}"""

STATE_SCRIPT_IDS = {"__NEXT_DATA__", "__NUXT_DATA__", "__APOLLO_STATE__", "__INITIAL_STATE__"}
# Scripts that hold data, not code, whether or not they have an id (SvelteKit, Drupal, Qwik).
STATE_SCRIPT_TYPES = {"application/json", "qwik/json", "qwik/state"}
VIEWSTATE_FIELDS = {"__VIEWSTATE", "javax.faces.ViewState"}
URL_ATTRS = {"href", "src", "action", "formaction", "poster", "data", "srcset", "content"}
_STATE_ASSIGN = re.compile(r"window\.(__[A-Z_]+__)\s*=\s*(\{.{2,1000000}?\})\s*;?\s*$", re.S)
# Hidden inputs and data-* attributes: what the name says the value is.
_FIELD_KINDS = [
    ("price", re.compile(r"price|amount|total|cost|discount|fee|subtotal")),
    ("role", re.compile(r"role|isadmin|is_admin|permission|usertype|user_type|plan|tier")),
    ("user id", re.compile(r"(user|account|customer|owner)_?id")),
]
_NORMAL_FIELDS = re.compile(
    r"csrf|xsrf|authenticity_token|requestverificationtoken|nonce|^state$|captcha|recaptcha|"
    r"turnstile|^_token$|honeypot|timezone|locale|redirect|return_?to",
    re.I,
)
# A hidden input named like a password or key, with a value (research: password-in-hidden-input).
_SECRET_INPUT = re.compile(
    r"^(?:.*_)?(?:pass(?:word|wd)?|pwd|secret|api_?key|private_?key)(?:_.*)?$", re.I
)
_DEV_NOTE = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")
_CREDENTIAL = re.compile(r"(password|passwd|pwd|api[_-]?key|secret|token)\s*[:=]\s*\S{4,}", re.I)
# Framework markers (React <!--$-->, Vue <!--[-->), IE conditionals and empty comments.
_MARKER = re.compile(r"^\s*(\$\??|/\$|\[|\]|!?\[if [^\]]*\]|<!\[endif\]|/?ko .*|)\s*$", re.I)
_GENERATOR = re.compile(r"^(.*?\S)\s+v?(\d+(?:\.\d+)+)\b")
MAX_ATTRS = 3000
MAX_ATTR = 4000


def _field_kind(name: str) -> str | None:
    if not name or _NORMAL_FIELDS.search(name):
        return None
    low = name.lower().replace("-", "_")
    return next((kind for kind, rx in _FIELD_KINDS if rx.search(low)), None)


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.state: dict[str, tuple[str, str]] = {}  # name -> (format, text)
        self.viewstate: list[str] = []
        self.inline: list[str] = []
        self.fields: list[dict[str, str]] = []
        self.secret_inputs: list[str] = []
        self.attrs: list[tuple[str, str]] = []  # (where, value) for the key scan
        self.meta: list[tuple[str, str]] = []
        self.comments: list[str] = []
        self.urls: list[str] = []
        self.head: list[str] = []  # raw <meta>, <link> and <base> tags
        self.generator = ""
        self._script: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        for k in URL_ATTRS & a.keys():
            if k == "srcset":
                self.urls += [c.split()[0] for c in a[k].split(",") if c.strip()]
            elif k != "content" or a[k].startswith(("http://", "https://", "/")):
                self.urls.append(a[k])
        if tag == "script":
            sid, typ = a.get("id", ""), a.get("type", "").lower()
            if sid in STATE_SCRIPT_IDS or typ in STATE_SCRIPT_TYPES:
                self._script = _script_name(a)
            elif not a.get("src") and typ in ("", "text/javascript", "module"):
                self._script = ""  # plain inline script: may assign window.__STATE__
            self._buf = []
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")[:80]
        if tag in ("meta", "link", "base"):
            if len(self.head) < 300:
                self.head.append((self.get_starttag_text() or "")[:MAX_ATTR])
            name = a.get("name") or a.get("property") or a.get("http-equiv") or a.get("rel") or tag
            for k in ("content", "href"):
                if a.get(k):
                    self.meta.append((f"{tag} {name}"[:60], a[k][:MAX_ATTR]))
            if tag == "meta" and name.endswith("/config/environment") and a.get("content"):
                self._add("ember", "Ember config/environment", a["content"])
            return
        # State frameworks keep in attributes: Inertia, Livewire, Astro islands.
        if a.get("data-page", "").startswith("{"):
            self._add("json", "Inertia data-page", a["data-page"])
        if a.get("wire:snapshot", "").startswith("{"):
            self._add("json", "Livewire wire:snapshot", a["wire:snapshot"])
        if tag == "astro-island" and a.get("props", "").startswith("{"):
            self._add("astro", "Astro island props", a["props"])
        name = a.get("name") or a.get("id") or ""
        if tag == "input" and name in VIEWSTATE_FIELDS:
            kind = decode.viewstate(name, a.get("value", ""))
            if kind:
                self.viewstate.append(kind)
            return  # base64 state, not a key; never deserialized
        if tag == "input" and a.get("type", "").lower() in ("hidden", "password"):
            kind = _field_kind(name)
            if kind and a.get("value") and a["type"].lower() == "hidden":
                self.fields.append({"name": name[:60], "kind": kind, "where": "hidden input"})
            value = a.get("value", "")
            if (
                value
                and not leaks.placeholder(value)
                and (a["type"].lower() == "password" or _SECRET_INPUT.match(name))
                and not _NORMAL_FIELDS.search(name)
            ):
                self.secret_inputs.append(name[:60] or "password field")
        for k, v in a.items():
            if k.startswith("data-"):
                kind = _field_kind(k[5:])
                if kind and v:
                    self.fields.append({"name": k[:60], "kind": kind, "where": "data attribute"})
            if len(v) >= 16 and len(self.attrs) < MAX_ATTRS and not _NORMAL_FIELDS.search(name):
                where = f"{tag} {name}".strip() if k == "value" else f"{tag} {k}"
                self.attrs.append((where[:60], v[:MAX_ATTR]))

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._script is not None:
            text = "".join(self._buf)
            if self._script:
                fmt = "nuxt3" if self._script == "__NUXT_DATA__" else "json"
                if self._script.startswith("SvelteKit"):
                    fmt = "sveltekit"
                self._add(fmt, self._script, text)
            else:
                self.inline.append(text)
            self._script = None

    def handle_comment(self, data: str) -> None:
        if data.lstrip().startswith("Blazor-"):
            self._add("blazor", "Blazor component state", data)
        elif not _MARKER.match(data) and len(self.comments) < 500:
            self.comments.append(data.strip())

    def _add(self, fmt: str, name: str, text: str) -> None:
        if len(self.state) >= MAX_BLOBS:
            return
        unique, n = name[:60], 2
        while unique in self.state:
            unique, n = f"{name[:56]} #{n}", n + 1
        self.state[unique] = (fmt, text)


# Head patterns that capture any host: they count only when the host looks internal or staging.
_HOST_PATTERNS = {"link.points_at_internal_host", "meta.csp_report_host"}


def _head_ok(pattern_id: str, host: str, app_host: str) -> bool:
    if pattern_id not in _HOST_PATTERNS:
        return True
    host = host.lower()
    staging = next(p for p in leaks.patterns("url") if p.id == "url.staging_host")
    return host != app_host and bool(staging.regex.search(host) or internal_hosts(host, app_host))


def _quotes_secret(comment: str) -> bool:
    return bool(
        _CREDENTIAL.search(comment)
        or leaks.JWT.search(comment)
        or leaks.text_patterns(
            [comment], "comment", lambda pid, _: pid == "comment.credential_pair"
        )
        or leaks.scan(comment, "comment")
    )


def _script_name(a: dict[str, str]) -> str:
    if a.get("id"):
        return a["id"]
    if "data-sveltekit-fetched" in a:
        return "SvelteKit fetch " + urlsplit(a.get("data-url", "")).path[:40]
    return a.get("data-drupal-selector") or a.get("type") or "application/json"


def _decode(fmt: str, text: str) -> Any:
    """The data a blob holds, whatever format the framework wrote it in."""
    if fmt == "ember":
        return decode.ember_config(text)
    if fmt == "blazor":
        return decode.blazor_state(text)
    try:
        data = json.loads(text[:MAX_STATE])
    except ValueError:
        return None
    if fmt == "nuxt3":
        return decode.devalue(data)
    if fmt == "astro":
        return decode.astro_props(data)
    if fmt == "sveltekit":
        return decode.sveltekit_body(data)
    return data


def _scan_surface(items: list[tuple[str, str]], surface: str) -> list[dict[str, Any]]:
    lines = [v.replace("\n", " ").replace("\r", " ") for _, v in items]
    return leaks.scan("\n".join(lines), surface, [w for w, _ in items])


def _split(hits: list[dict[str, Any]]) -> tuple[list[Any], list[Any], list[Any]]:
    """Keys, tokens (decoded JWTs) and public-by-design keys."""
    keys, tokens, public = [], [], []
    for h in hits:
        if h["public"]:
            public.append({k: h[k] for k in ("label", "masked", "where", "public")})
        elif h["rule"] == "jwt":
            j = h["jwt"]
            tokens.append(
                {"where": h["where"], "kind": j["kind"], "tier": h["tier"], "claims": j["claims"]}
            )
        elif h["tier"] != "suspicious":  # an account SID or a host alone isn't a secret
            keys.append({k: h[k] for k in ("rule", "label", "masked", "where", "tier")})
    return keys, tokens, public


def summarize(
    html: str, extra: dict[str, Any], app_host: str, page_url: str = ""
) -> dict[str, Any]:
    """Privacy-safe summary of one rendered page: what DOM_JS returned plus the page's HTML."""
    r = _Reader()
    with contextlib.suppress(AssertionError, ValueError):
        r.feed(html[:MAX_HTML])  # if html.parser gives up part-way, keep what it read
    blobs = dict(r.state)
    for text in r.inline:
        m = _STATE_ASSIGN.search(text.strip())
        if m:
            blobs.setdefault(m.group(1), ("json", m.group(2)))
    runtime = {k: v for k, v in (extra.get("globals") or {}).items() if isinstance(v, str)}
    blobs.update({k: ("json", v) for k, v in runtime.items()})
    decoded: dict[str, Any] = {name: _decode(fmt, text) for name, (fmt, text) in blobs.items()}
    flight = decode.next_flight(html[: MAX_HTML * 2])
    if flight:
        decoded["Next.js flight data"] = flight
    state, debug = [], []
    public: list[dict[str, Any]] = []
    for name, data in decoded.items():
        if data is None:
            continue
        # Scripts in the HTML already go through js_checks' key scan; runtime state doesn't.
        raw = runtime.get(name, "")
        hit = scan_value(data, app_host, raw)
        if not hit:
            continue
        public += hit.pop("public_keys", [])
        entry = {"name": name[:60], **hit}
        if hit["sensitive"]:
            state.append(entry)
        elif hit.get("debug") or hit.get("flags"):
            debug.append({k: entry[k] for k in ("name", "debug", "flags") if k in entry})
    found = (
        _scan_surface([("HTML comment", c) for c in r.comments], "comment")
        + _scan_surface(r.attrs, "attr_value")
        + _scan_surface(r.meta, "meta")
    )
    keys, tokens, pub = _split(found)
    public += pub
    keys += [
        {
            "rule": "password-in-hidden-input",
            "label": "password or key in a form field",
            "masked": "",
            "where": f"input {n}",
            "tier": "high",
        }
        for n in r.secret_inputs
    ]
    notes = [c for c in r.comments if _DEV_NOTE.search(c)]
    comment_hosts = sorted({h for c in r.comments for h in internal_hosts(c, app_host)})[:MAX_LIST]
    creds = sum(1 for c in r.comments if _CREDENTIAL.search(c))
    hidden = [
        h
        for h in (extra.get("hidden") or [])
        if isinstance(h, dict) and (is_private_path(h.get("target", "")) or h.get("word"))
    ]
    urls = r.urls + [u for c in r.comments for u in suspicious.urls_in_text(c)]
    links = suspicious.match(urls, page_url or f"https://{app_host}/", app_host)
    gen = _GENERATOR.match(r.generator)
    fields = list({(f["name"], f["where"]): f for f in r.fields}.values())
    return {
        "state": state[:MAX_LIST],
        "fields": fields[:MAX_LIST],
        "tokens": tokens[:MAX_LIST],
        "debug_state": debug[:MAX_LIST],
        "viewstate": sorted(set(r.viewstate)),
        "links": links,
        "keys": keys[:MAX_LIST],
        "public_keys": list({p["masked"] + p["label"]: p for p in public}.values())[:MAX_LIST],
        "comments": {
            "notes": len(notes),
            # A note that also holds a credential or key is counted, never quoted (rule 18).
            "examples": [n[:100] for n in notes if not _quotes_secret(n)][:3],
            "hosts": comment_hosts,
            "credentials": creds,
            "patterns": leaks.text_patterns(r.comments, "comment"),
        },
        "head": leaks.text_patterns(
            r.head, "meta", lambda pid, host: _head_ok(pid, host, app_host)
        ),
        "hidden_admin": hidden[:MAX_LIST],
        "generator": f"{gen.group(1)} {gen.group(2)}" if gen else "",
    }
