"""Shapes of the SecFlash code catalogue: a code (SF-<GROUP>-<number>), the group and subgroup it
belongs to, and the preset text we wrote for it (why it matters, fix steps, an optional snippet,
examples per stack, when it may be a false alarm, references).
Plain dataclasses, no logic beyond reading the code string.
Uses: nothing. Used by: core.codes and its tables.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Snippet:
    lang: str  # label shown above the code, e.g. "nginx" or "DNS TXT · _dmarc"
    code: str


@dataclass(frozen=True)
class Preset:
    """Text written by us for one kind of finding: plain words, short."""

    why: str
    steps: tuple[str, ...]
    snippet: Snippet | None = None
    # The same fix written for each stack it applies to (nginx, Caddy, Apache, vercel.json,
    # Netlify _headers, Cloudflare, Next.js, Express...): lang names the stack.
    examples: tuple[Snippet, ...] = ()
    # One plain line: when this finding might not be a real problem.
    false_alarm: str = ""
    # (label, url) pairs to OWASP, MDN, web.dev or an RFC.
    refs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Code:
    code: str  # "SF-SEC-104": never reused or renumbered
    name: str  # what kind of finding it is, in a few words
    # check_ids this code covers: exact ids, or prefixes ending in "." (keys., zap.).
    match: tuple[str, ...] = ()
    # Shown under "passed" when a check in `sources` ran in the scan and found nothing of this kind.
    passed: str = ""
    sources: tuple[str, ...] = ()
    # The code of the finding this one duplicates (a ZAP rule that says what the headers check
    # says): the report shows one row, "also found by" the other check.
    same_as: str = ""
    preset: Preset | None = None
    # A catch-all covers different finding kinds (any ZAP rule without its own code), so the
    # report keeps one row per check_id under it and shows the rule id.
    catch_all: bool = False
    # OWASP Top 10 category ids ("A05", core.codes.owasp has the edition and names), and the CWE
    # numbers where one or two clearly fit. Empty when none honestly does.
    owasp: tuple[str, ...] = ()
    cwe: tuple[int, ...] = ()
    # NIST SP 800-53 Rev. 5 control ids ("SC-8(1)"). Filled in by core.codes.controls from the
    # CWEs or its own table (which also adds CWEs to a few codes); never set here.
    nist: tuple[str, ...] = ()
    # MITRE ATT&CK technique ids ("T1098.004", core.codes.attack has the names) the finding would
    # serve or shows signs of. Empty when none honestly does.
    attack: tuple[str, ...] = ()
    # Detections only: how sure the signal is on a small Linux box ("high", "medium" or "low")
    # and, in one short sentence, what else looks the same. Empty means high: a changed file
    # is a fact.
    confidence: tuple[str, str] = ("", "")

    @property
    def group_code(self) -> str:
        return self.code.split("-")[1]

    @property
    def number(self) -> int:
        return int(self.code.split("-")[2])

    @property
    def subgroup(self) -> int:
        return self.number // 100 * 100


@dataclass(frozen=True)
class Subgroup:
    number: int  # 100, 200, ... (0 is "Other": findings no code knows yet)
    name: str
    # The check kinds (core.checks) that look at this subgroup: it is "checked" in a scan that
    # ran one of them.
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class Group:
    key: str  # security, exposure, speed, email
    code: str  # SEC, EXP, SPD, EML
    name: str
    subgroups: tuple[Subgroup, ...] = field(default_factory=tuple)

    def subgroup(self, number: int) -> Subgroup:
        for s in self.subgroups:
            if s.number == number:
                return s
        return Subgroup(number, "Other")
