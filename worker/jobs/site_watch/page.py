"""What the site content watch reads off one page's HTML: the title and top headings, the forms
that ask for a password or a card (and the host each posts to), the hosts its scripts load from,
frames that fill the page, a meta refresh, and two sketches (hashes only) of the visible text and
of the tag structure, for telling "the same page, edited" from "another page". Only state() is
ever stored: the title, hosts, counts and hashes, never the page's text.

Uses: the standard library. Used by: worker.jobs.site_watch (compare, read, run).
"""

import contextlib
import hashlib
import heapq
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

MAX_HTML = 2_000_000
MAX_TITLE = 200
MAX_HEADINGS = 5
MAX_WORDS = 4000
MAX_TAGS = 4000
# A sketch keeps the SKETCH smallest hashes of a set of shingles (a "bottom-k" sketch). Two
# sketches give the share of shingles two pages have in common to within a few points, from
# 128 numbers a page, whatever its size.
SKETCH = 128
WORD_SHINGLE = 3  # three words in a row: a moved paragraph still matches, a rewritten one doesn't
TAG_SHINGLE = 3
# A frame "fills the page" when the page says little else than the frame.
FRAME_PAGE_WORDS = 20

_SKIP = frozenset({"script", "style", "noscript", "template", "svg"})
_HEADINGS = frozenset({"h1", "h2"})
_WORD = re.compile(r"\w+")
_CARD_NAME = re.compile(r"card.?num|cc.?num|cardnumber|\bcvv\b|\bcvc\b|card.?cvc|card.?cvv", re.I)
# A class name that is a plain word (nav, hero, btn-primary). Generated ones (css-1x2y3z,
# Header_nav__x7Gh2, kZGoPQ) change with every build and are left out of the structure.
_PLAIN_CLASS = re.compile(r"[a-z][a-z_-]{0,29}")
_FULL = re.compile(r"(?:^|[;\s])(width|height)\s*:\s*100(?:%|vw|vh)", re.I)
_REFRESH = re.compile(r"^\s*(\d+)\s*[;,]\s*(?:url\s*=\s*)?['\"]?([^'\"]+)", re.I)
# Words a defacer leaves in the title or the top heading. Kept to the phrase that names them.
_DEFACED = re.compile(r"\b(?:hacked|h4cked|owned|0wned|pwned|pwn3d|defaced)\s+by\b", re.I)
# Brands whose sign-in page phishing kits copy most. Matched in the title and top headings only:
# "Sign in with Google" on a button is no match.
BRANDS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.I))
    for name, pattern in (
        ("PayPal", r"\bpaypal\b"),
        ("Microsoft", r"\bmicrosoft\b|\boffice\s?365\b|\boutlook\b|\bonedrive\b"),
        ("Apple", r"\bapple\s?id\b|\bicloud\b"),
        ("Google", r"\bgoogle\b|\bgmail\b"),
        ("Amazon", r"\bamazon\b"),
        ("Netflix", r"\bnetflix\b"),
        ("Facebook", r"\bfacebook\b"),
        ("Instagram", r"\binstagram\b"),
        ("Chase", r"\bchase\s+(?:bank|online)\b"),
        ("Wells Fargo", r"\bwells\s+fargo\b"),
        ("Bank of America", r"\bbank\s+of\s+america\b"),
        ("DHL", r"\bdhl\b"),
    )
)


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def _hash(text: str) -> int:
    """48 bits: whole numbers JSON keeps exact."""
    return int.from_bytes(hashlib.blake2b(text.encode(), digest_size=6).digest(), "big")


def sketch(tokens: list[str], size: int) -> list[int]:
    """The SKETCH smallest hashes of the tokens' shingles (runs of `size` tokens), sorted."""
    if not tokens:
        return []
    if len(tokens) < size:
        shingles = {" ".join(tokens)}
    else:
        shingles = {" ".join(tokens[i : i + size]) for i in range(len(tokens) - size + 1)}
    return heapq.nsmallest(SKETCH, {_hash(s) for s in shingles})


def similarity(a: list[int], b: list[int]) -> float:
    """The share of shingles two sketches have in common (Jaccard), 0.0 to 1.0. Two empty pages
    are the same page; an empty one and a full one have nothing in common."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    in_a, in_b = set(a), set(b)
    smallest = heapq.nsmallest(SKETCH, in_a | in_b)
    return sum(1 for h in smallest if h in in_a and h in in_b) / len(smallest)


@dataclass
class Form:
    action: str = ""
    password: bool = False
    card: bool = False


@dataclass
class PageFacts:
    """One page as read. Not stored as it is: see state()."""

    url: str  # the address that answered, after redirects
    page: str = ""  # the watched address that was asked for
    title: str = ""
    headings: list[str] = field(default_factory=list)
    # ("password" or "card", the host it posts to), each once.
    forms: list[tuple[str, str]] = field(default_factory=list)
    script_hosts: list[str] = field(default_factory=list)
    frame_hosts: list[str] = field(default_factory=list)  # frames that fill the page
    refresh_host: str = ""  # where a meta refresh sends the visitor, when to another address
    words: list[str] = field(default_factory=list)
    text: list[int] = field(default_factory=list)
    tags: list[int] = field(default_factory=list)

    @property
    def top(self) -> str:
        """The title and top headings, the lines a visitor reads first."""
        return " \n ".join([self.title, *self.headings])

    def defaced_words(self) -> str:
        found = _DEFACED.search(self.top)
        return found.group(0).lower() if found else ""

    def brands(self) -> list[str]:
        return [name for name, pattern in BRANDS if pattern.search(self.top)]

    def mentions(self, name: str) -> bool:
        """Whether the page's title, headings or text say `name` (letters and digits only)."""
        wanted = "".join(_WORD.findall(name.lower()))
        if len(wanted) < 3:
            return False
        said = "".join(_WORD.findall(self.top.lower())) + " " + "".join(self.words)
        return wanted in said

    def state(self) -> dict[str, Any]:
        """What is kept of a look."""
        return {
            "title": self.title,
            "host": host_of(self.url),
            "forms": sorted(f"{kind}|{host}" for kind, host in self.forms),
            "hosts": sorted(self.script_hosts),
            "text": self.text,
            "tags": self.tags,
        }


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base = ""
        self.title: list[str] = []
        self.headings: list[list[str]] = []
        self.forms: list[Form] = []
        self.loose = Form()  # password and card fields outside any form
        self.scripts: list[str] = []
        self.frames: list[tuple[str, bool]] = []  # (src, fills the page)
        self.refresh = ""
        self.words: list[str] = []
        self.tags: list[str] = []
        self._skip = 0
        self._in_title = False
        self._seen_title = False
        self._heading = False
        self._form: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag in _SKIP:
            self._skip += 1
            return
        if self._skip:
            return
        if len(self.tags) < MAX_TAGS:
            first = (a.get("class") or "").split(" ", 1)[0]
            self.tags.append(f"{tag}.{first}" if _PLAIN_CLASS.fullmatch(first) else tag)
        if tag == "base" and a.get("href") and not self.base:
            self.base = a["href"]
        elif tag == "title" and not self._seen_title:
            self._in_title = self._seen_title = True
        elif tag in _HEADINGS and len(self.headings) < MAX_HEADINGS:
            self._heading = True
            self.headings.append([])
        elif tag == "form":
            self._form = Form(action=a.get("action", ""))
            self.forms.append(self._form)
        elif tag == "input":
            self._input(a)
        elif tag == "iframe" and a.get("src"):
            full = set(_FULL.findall(a.get("style", ""))) == {"width", "height"} or (
                a.get("width") == "100%" and a.get("height") == "100%"
            )
            self.frames.append((a["src"], full))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh" and not self.refresh:
            found = _REFRESH.match(a.get("content", ""))
            self.refresh = found.group(2).strip() if found else ""

    def _input(self, a: dict[str, str]) -> None:
        form = self._form or self.loose
        if a.get("type", "").lower() == "password":
            form.password = True
        named = f"{a.get('name', '')} {a.get('id', '')}"
        if a.get("autocomplete", "").lower().startswith("cc-") or _CARD_NAME.search(named):
            form.card = True

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self._skip = max(self._skip - 1, 0)
        elif tag == "title":
            self._in_title = False
        elif tag in _HEADINGS:
            self._heading = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        if self._in_title:
            self.title.append(data)
            return
        if self._heading:
            self.headings[-1].append(data)
        if len(self.words) < MAX_WORDS:
            self.words.extend(_WORD.findall(data.lower()))


def _one_line(parts: list[str], cap: int) -> str:
    return " ".join("".join(parts).split())[:cap]


def read_page(html: str, url: str, page: str = "") -> PageFacts:
    """The facts of one page. url: the address that answered (relative links resolve against it);
    page: the watched address that was asked for, when a redirect made them differ."""
    reader = _Reader()
    with contextlib.suppress(AssertionError, ValueError):
        reader.feed(html[:MAX_HTML])  # if html.parser gives up part-way, keep what it read
    base = urljoin(url, reader.base)
    page_host = host_of(url)
    facts = PageFacts(url=url, page=page or url, title=_one_line(reader.title, MAX_TITLE))
    facts.headings = [h for h in (_one_line(parts, MAX_TITLE) for parts in reader.headings) if h]
    for form in [*reader.forms, reader.loose]:
        host = host_of(urljoin(base, form.action)) or page_host
        for kind, has in (("password", form.password), ("card", form.card)):
            if has and (kind, host) not in facts.forms:
                facts.forms.append((kind, host))
    for src in reader.scripts:
        target = urljoin(base, src)
        host = host_of(target)
        if urlsplit(target).scheme in ("http", "https") and host and host not in facts.script_hosts:
            facts.script_hosts.append(host)
    facts.words = reader.words[:MAX_WORDS]
    if len(facts.words) < FRAME_PAGE_WORDS:
        facts.frame_hosts = sorted(
            {host_of(urljoin(base, src)) for src, full in reader.frames if full} - {""}
        )
    if reader.refresh:
        target = urljoin(base, reader.refresh)
        if urlsplit(target).scheme in ("http", "https"):
            facts.refresh_host = host_of(target)
    facts.text = sketch(facts.words, WORD_SHINGLE)
    facts.tags = sketch(reader.tags, TAG_SHINGLE)
    return facts
