"""Findings from the DOM exposure summaries: page state with secrets or other people's data,
keys and decoded tokens in the HTML, public-by-design keys (one finding per scan), debug state,
client-side view state, hidden fields the browser can change, comments, hidden admin links and
generator versions.
Uses: core.findings, .leaks, worker.jobs.security.tokens. Used by: worker.jobs.re_exposure.static.
"""

from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.re_exposure import leaks


def _f(
    check_id: str, sev: Severity, title: str, url: str, summary: str, ev: dict[str, Any]
) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.re,
        severity=sev,
        title=title,
        location=url,
        summary=summary,
        evidence={"page": url, **ev},
    )


SEVERITY = {"high": Severity.critical, "medium": Severity.medium, "suspicious": Severity.info}
TOKEN_WHY = {
    "supabase_service_role": "This is the Supabase service_role key. It skips every Row Level "
    "Security rule, so anyone reading the page can read and change all your data. Rotate it now.",
    "admin_token": "An admin-level login token is written into a page logged-out visitors get. "
    "Anyone who copies it may act as an admin until it expires.",
    "firebase_id_token": "A user's Firebase login token ended up in a public page. This usually "
    "means a cached page is handing one user's session to everyone.",
    "service_account": "A Google service-account token is in the page; the key that signed it "
    "is probably close by.",
    "unsigned": "A token in this page is unsigned (alg none). If your API accepts it, anyone can "
    "forge one.",
    "key_location": "The token's header points at its own key location; some servers can be "
    "tricked by that into accepting forged tokens.",
    "personal_data": "A token in this page carries personal data that anyone viewing the page "
    "source can decode.",
    "login_token": "A login-style token (JWT) is written into a page served to logged-out "
    "visitors. Its payload was decoded to judge it; the token itself was not stored.",
}


def public_keys_finding(page_url: str, keys: list[dict[str, Any]]) -> FindingIn:
    """One finding per scan for the keys meant to be public, saying what each depends on."""
    return _f(
        "re.dom_public_keys",
        Severity.info,
        f"{len(keys)} public-by-design key{'s' if len(keys) != 1 else ''} in the page",
        page_url,
        "These keys are meant to be in the browser. Each is only safe if the setting it depends "
        "on is right (security rules, key restrictions, Row Level Security).",
        {"keys": keys},
    )


def findings(page_url: str, s: dict[str, Any] | None) -> list[FindingIn]:
    """Findings for one page's DOM summary."""
    if not s:
        return []
    out: list[FindingIn] = []
    state = s.get("state") or []
    if state:
        secret = any(
            b["secret_fields"] or b.get("keys") or b.get("token_tier") == "high" for b in state
        )
        people = max(b["emails"] for b in state)
        names = ", ".join(b["name"] for b in state[:3])
        what = []
        if any(b["secret_fields"] or b.get("keys") for b in state):
            what.append("secret fields")
        if any(b["tokens"] for b in state):
            what.append("login tokens")
        if people > 1:
            what.append(f"{people} email addresses")
        pii = sorted({t for b in state for t in b.get("personal_data", {})})
        if pii:
            what.append("personal data (" + ", ".join(pii[:4]) + ")")
        if any(b["role_fields"] for b in state):
            what.append("role or permission flags")
        if any(b.get("internal_fields") for b in state):
            what.append("internal server addresses")
        out.append(
            _f(
                "re.dom_state_data",
                Severity.critical if secret else Severity.medium,
                f"Page data ({names}) carries {', '.join(what)}",
                page_url,
                "Frameworks put the data a page was built from into the HTML. This page sends a "
                "logged-out visitor more than it shows: anything in it can be read with View "
                "source. Values were not stored, only field names and counts.",
                {"blobs": state},
            )
        )
    keys = s.get("keys") or []
    if keys:
        tier = leaks.worst([k["tier"] for k in keys])
        labels = sorted({k["label"] for k in keys})
        out.append(
            _f(
                "re.dom_secret_key",
                SEVERITY[tier],
                "Secret key in the page HTML: " + ", ".join(labels[:3]),
                page_url,
                "A key or password sits in an HTML comment, an attribute, a <head> tag or the "
                "page's runtime state. Anyone who views the page source can copy it. Only the "
                "first and last 4 characters were kept.",
                {"keys": keys},
            )
        )
    tokens = [
        t if isinstance(t, dict) else {"where": t, "kind": "login_token", "tier": "medium"}
        for t in s.get("tokens") or []
    ]
    if tokens:
        tier = leaks.worst([t["tier"] for t in tokens])
        top = max(tokens, key=lambda t: leaks.TIERS.index(t["tier"]))
        out.append(
            _f(
                "re.dom_tokens",
                SEVERITY[tier],
                f"A {leaks.JWT_LABELS.get(top['kind'], 'login token')} sits in the page HTML",
                page_url,
                TOKEN_WHY.get(top["kind"], TOKEN_WHY["login_token"]),
                {"fields": tokens},
            )
        )
    debug = s.get("debug_state") or []
    if debug:
        out.append(
            _f(
                "re.dom_debug_state",
                Severity.info,
                "Page data says debug mode, a test environment or unreleased features",
                page_url,
                "The page's state tells every visitor it runs with debug switches on, in a "
                "development or staging environment, or lists feature flags named like "
                "unreleased or internal features. It tells people which switches to try.",
                {"blobs": debug},
            )
        )
    vs = s.get("viewstate") or []
    if vs:
        jsf = "jsf" in vs
        out.append(
            _f(
                "re.client_view_state",
                Severity.critical if jsf else Severity.info,
                "JSF view state is a serialized Java object in the page"
                if jsf
                else "ASP.NET ViewState is readable (not encrypted)",
                page_url,
                "The page keeps its view state on the client as a serialized Java object. If "
                "it isn't encrypted and signed, sending a crafted one back can run code on the "
                "server (insecure deserialization)."
                if jsf
                else "The page's __VIEWSTATE decodes to readable data. Anyone can read what is in "
                "it, and if it isn't MAC-protected it can be tampered with.",
                {"kinds": vs},
            )
        )
    fields = s.get("fields") or []
    if fields:
        kinds = sorted({f["kind"] for f in fields})
        out.append(
            _f(
                "re.dom_client_values",
                Severity.info,
                f"Hidden fields hold {', '.join(kinds)} values the browser can change",
                page_url,
                "Anyone can edit hidden inputs and data attributes before a form is sent. "
                "Heuristic: fine if the server looks these up itself; a problem if it trusts them.",
                {"fields": fields},
            )
        )
    c = s.get("comments") or {}
    pats = [p for p in c.get("patterns") or [] if p["tier"] != "suspicious"]
    if c.get("notes") or c.get("hosts") or c.get("credentials") or pats:
        bad = bool(c.get("hosts") or c.get("credentials"))
        tier = leaks.worst([p["tier"] for p in pats] + (["medium"] if bad else []))
        what = [
            w
            for w, on in (
                ("credentials", c.get("credentials")),
                ("internal addresses", c.get("hosts")),
                ("developer notes", c.get("notes")),
            )
            if on
        ] + [p["id"].split(".", 1)[1].replace("_", " ") for p in pats]
        out.append(
            _f(
                "re.html_comments",
                SEVERITY[tier] if pats or bad else Severity.info,
                "HTML comments with " + ", ".join(list(dict.fromkeys(what))[:4]),
                page_url,
                "Comments ship to every visitor. They tell a reader what's unfinished, where "
                "the other servers are and sometimes how to log in.",
                c,
            )
        )
    head = [p for p in s.get("head") or [] if p["tier"] != "suspicious"]
    if head:
        out.append(
            _f(
                "re.head_leaks",
                SEVERITY[leaks.worst([p["tier"] for p in head])],
                "The page's <head> names "
                + ", ".join(p["id"].split(".", 1)[1].replace("_", " ") for p in head[:3]),
                page_url,
                head[0]["message"],
                {"tags": head},
            )
        )
    if s.get("hidden_admin"):
        out.append(
            _f(
                "re.dom_hidden_admin",
                Severity.medium,
                "Admin or debug links hidden in the page",
                page_url,
                "The page carries links or buttons hidden with CSS that point at private areas. "
                "Hiding them stops nobody: they're in the HTML.",
                {"elements": s["hidden_admin"]},
            )
        )
    if s.get("generator"):
        out.append(
            _f(
                "re.generator_version",
                Severity.info,
                f"The page names its exact platform version: {s['generator']}",
                page_url,
                "A generator tag with a version tells attackers which known holes to try.",
                {"generator": s["generator"]},
            )
        )
    return out
