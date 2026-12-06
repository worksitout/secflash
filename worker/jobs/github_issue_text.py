"""The words SecFlash writes in an issue tracker for the issues sync: an issue's title and body
(what was found, where, why it matters and how to fix, from the SecFlash preset text), the comments
when it closes or reopens, and the Logs line. One set of blocks, shown as Markdown (GitHub, Linear),
Atlassian Document Format (Jira) or HTML (Plane, Asana). Never secret values, raw evidence or
personal data: text from a check is masked (app.services.text_mask), a key
finding names only the key's type and where it is, and site text can't mention people or inject
markup.

Uses: app.services.text_mask (mask), app.services.report_rows (shown_location), core.codes,
core.config, core.secret_places. Used by: worker.jobs.github_issues, worker.jobs.trackers
(linear, jira, html_body), tests.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.models import App, Finding
from app.services.text_mask import mask
from core.codes import Code, resolve
from core.config import get_settings
from core.secret_places import more_places, shown_place

TITLE_MAX = 250  # GitHub allows 256
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>!#|~])")
ZWSP = "\u200b"  # after an @, so site text can't mention a GitHub user
RATIO = "\u2236"  # stands in for ":" while a title is masked (see _name)
FOOT = (
    "Opened by SecFlash. It closes this issue when a report no longer sees the problem, and the "
    "evidence stays in SecFlash."
)


@dataclass(frozen=True)
class Block:
    """One piece of an issue's body. kind: p, h, ol, code, mono, link or foot."""

    kind: str
    text: str = ""
    items: tuple[str, ...] = ()
    lang: str = ""
    href: str = ""


def escape(text: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", text)


def public_base() -> str:
    """SECFLASH_BASE_URL when people outside this machine can open it, else "" (a localhost
    tunnel or a private address is no use in a link on GitHub)."""
    base = get_settings().secflash_base_url.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return ""
    try:
        if not ipaddress.ip_address(host).is_global:
            return ""
    except ValueError:
        pass
    return base


def plain(text: str, cap: int) -> str:
    """Site or check text made safe: masked, and an @ that can't mention anyone."""
    return mask(text, cap).replace("@", "@" + ZWSP)


def _name(text: str, cap: int) -> str:
    """A title made safe like plain, but kept whole: mask() hides a line whose part before a
    colon names a key ("Secret key in public JS: Stripe"), which for a title is the key's type,
    not its value. Tokens, emails and long values are still replaced."""
    return plain(text.replace(":", RATIO), cap).replace(RATIO, ":")


def is_secret(f: Finding, code: Code | None) -> bool:
    """A key or secret finding: only its type and place go to GitHub."""
    if f.check_id.startswith(("keys.", "code.secret.")):
        return True
    return code is not None and code.group_code == "EXP" and code.subgroup == 300


def where(f: Finding) -> str:
    """The finding's place without SecFlash's internal #suffix (which can hold a masked key). A
    key found in several places names its main file and how many more there are."""
    loc = shown_place(f.location, f.evidence)
    if loc != f.location:
        return plain(loc + more_places(f.evidence), 300).replace("`", "'")
    return plain(loc.split("#", 1)[0], 300).replace("`", "'")


def issue_title(f: Finding, app: App) -> str:
    code = resolve(f.check_id, f.category)
    tag = f"[{code.code}]" if code else "[SecFlash]"
    title = f"{tag} {_name(f.title, 180)} on {_name(app.name, 60)}"
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 1] + "…"


def _blocks(f: Finding, app: App, base: str, md: bool) -> list[Block]:
    """The body, with Markdown's special characters escaped when md (no links, images or HTML);
    without it the text is shown as text, so nothing needs escaping."""
    esc = escape if md else str
    code = resolve(f.check_id, f.category)
    secret = is_secret(f, code)
    found = esc(_name(f.title, 300))
    if code:
        found = f"{esc(plain(code.name, 120))}: {found}"
    name = esc(plain(app.name, 80))
    url = esc(plain(app.url or app.repo or "", 200))
    out = [
        Block("p", f"SecFlash found this on {f'**{name}**' if md else name} ({url})."),
        Block("h", "What was found"),
        Block("p", found + ("" if found.endswith(".") else ".")),
    ]
    if f.summary and not secret:
        out.append(Block("p", esc(plain(f.summary, 600))))
    if secret:
        out.append(Block("p", "The value itself stays in SecFlash."))
    loc = where(f)
    if loc:
        out += [Block("h", "Where"), Block("mono", loc)]
    preset = code.preset if code else None
    if preset:
        out += [
            Block("h", "Why it matters"),
            Block("p", preset.why),
            Block("h", "How to fix"),
            Block("ol", items=tuple(preset.steps)),
        ]
        if preset.snippet:
            out.append(Block("code", preset.snippet.code, lang=preset.snippet.lang))
    elif f.fix:
        out += [Block("h", "How to fix"), Block("p", esc(plain(f.fix, 1200)))]
    facts = [f"Severity: {f.severity}"]
    if code:
        facts.append(f"code {code.code}")
    facts.append(f"first seen {f.first_seen.date().isoformat()}")
    out.append(Block("p", " · ".join(facts)))
    if base:
        out.append(Block("link", "Open the issue in SecFlash", href=f"{base}/issues/{f.id}"))
    out.append(Block("foot", FOOT))
    return out


def issue_blocks(f: Finding, app: App, base: str = "") -> list[Block]:
    """The body's blocks as plain text (nothing escaped), for a tracker that writes its own
    markup from them (worker.jobs.trackers.html_body: Plane, Asana)."""
    return [b for b in _blocks(f, app, base, md=False) if b.text or b.items]


def _markdown(b: Block, small: bool) -> str:
    if b.kind == "h":
        return f"### {b.text}"
    if b.kind == "mono":
        return f"`{b.text}`"
    if b.kind == "ol":
        return "\n".join(f"{i}. {step}" for i, step in enumerate(b.items, 1))
    if b.kind == "code":
        return f"{b.lang}:\n\n```\n{b.text}\n```"
    if b.kind == "link":
        return f"[{b.text}]({b.href})"
    if b.kind == "foot" and small:
        return f"<sub>{b.text}</sub>"
    return b.text


def issue_body(f: Finding, app: App, base: str = "", small: bool = True) -> str:
    """Markdown. small: the closing line in <sub> (GitHub shows it small; Linear wouldn't)."""
    return "\n\n".join(_markdown(b, small) for b in _blocks(f, app, base, md=True))


def _adf_text(text: str, mark: dict[str, Any] | None = None) -> dict[str, Any]:
    node: dict[str, Any] = {"type": "text", "text": text}
    if mark:
        node["marks"] = [mark]
    return node


def _adf_para(text: str, mark: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"type": "paragraph", "content": [_adf_text(text, mark)]}


def _adf(b: Block) -> dict[str, Any]:
    if b.kind == "h":
        return {"type": "heading", "attrs": {"level": 3}, "content": [_adf_text(b.text)]}
    if b.kind == "mono":
        return _adf_para(b.text, {"type": "code"})
    if b.kind == "ol":
        steps = [{"type": "listItem", "content": [_adf_para(step)]} for step in b.items if step]
        return {"type": "orderedList", "content": steps}
    if b.kind == "code":
        return {"type": "codeBlock", "content": [_adf_text(b.text)]}
    if b.kind == "link":
        return _adf_para(b.text, {"type": "link", "attrs": {"href": b.href}})
    return _adf_para(b.text)


def _adf_doc(content: list[dict[str, Any]]) -> dict[str, Any]:
    return {"type": "doc", "version": 1, "content": content}


def issue_adf(f: Finding, app: App, base: str = "") -> dict[str, Any]:
    """The body as Atlassian Document Format, which Jira's v3 API requires. Text nodes are only
    ever text, and an empty one is refused, so empty blocks are left out."""
    blocks = [b for b in _blocks(f, app, base, md=False) if b.text or b.items]
    return _adf_doc([_adf(b) for b in blocks])


def adf_note(text: str) -> dict[str, Any]:
    """A comment as Atlassian Document Format."""
    return _adf_doc([_adf_para(text)])


def fixed_comment(f: Finding) -> str:
    day = (f.fixed_at or f.last_seen).date().isoformat()
    return (
        f"Fixed in SecFlash scan {day}: the report no longer sees this problem, so SecFlash "
        "closed this issue."
    )


def ignored_comment(status: str = "ignored") -> str:
    word = "Marked as expected" if status == "expected" else "Ignored"
    return (
        f"{word} in SecFlash, so closed as not planned. If it is reopened in SecFlash, this "
        "issue reopens too."
    )


def reopened_comment(f: Finding, was: str) -> str:
    if was == "fixed":
        day = f.last_seen.date().isoformat()
        return f"Seen again in SecFlash scan {day}, so SecFlash reopened this issue."
    return "Reopened in SecFlash, so this issue is open again."


def log_text(
    app: App, opened: int, closed: int, reopened: int, waiting: int, name: str = "GitHub"
) -> str:
    """ "Opened 3 GitHub issues for Shop", "Opened 2, closed 1 and reopened 1 Linear issues..."."""
    parts = [
        f"{verb} {n}"
        for verb, n in (("opened", opened), ("closed", closed), ("reopened", reopened))
        if n
    ]
    if not parts:
        text = f"No {name} issue changes for {app.name}"
    else:
        joined = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
        noun = "issue" if opened + closed + reopened == 1 else "issues"
        text = f"{joined[0].upper()}{joined[1:]} {name} {noun} for {app.name}"
    if waiting:
        text += f"; {waiting} more wait for the next sync"
    return text
