"""The checks that read a tree of files as text, with no tool and nothing run: AI agent config
files (worker.jobs.code_agents), the holes AI coding tools leave (worker.jobs.code_rules),
mobile apps (worker.jobs.code_mobile: security rules and store rules) and JavaScript libraries
copied into the tree (worker.jobs.code_libs). One list, READERS, so
every place that has a tree of readable files runs the same ones: the code scan on a clone or an
uploaded repo zip, and the build check on an unpacked mobile build. A new reader of this shape
is added to the list once and runs in all of them.

A reader is `scan(root, label, ref, include, exclude, already)` and returns an object with
`findings`, `status` (one line for the scanners list) and `keep_open(check_id, evidence)`.
`already` is what was found before it in this run (the tool scanners' findings, then the
earlier readers'), so a reader can leave out what is already reported: the mobile reader skips a
key gitleaks reported on the same line. A reader may also carry `stack`, the mobile frameworks
it found, which read() hands on as `mobile` for Inventory, and `languages`, the source files it
read per language, which read() adds up.
Uses: worker.jobs (code_agents, code_libs, code_mobile, code_rules). Used by: worker.jobs.code_scan,
worker.jobs.build.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.findings import FindingIn
from worker.jobs import code_agents, code_libs, code_mobile, code_rules

Reader = Callable[[Path, str, str, list[str], list[str], list[FindingIn]], Any]
# (name in the scan's scanners list, the reader). The order matters: a later reader sees what
# the earlier ones found.
READERS: tuple[tuple[str, Reader], ...] = (
    (
        "agent config",
        lambda root, label, ref, inc, exc, _: code_agents.scan(root, label, ref, inc, exc),
    ),
    (
        "code rules",
        lambda root, label, ref, inc, exc, _: code_rules.scan(root, label, ref, inc, exc),
    ),
    ("mobile app", code_mobile.scan),
    (
        "copied libraries",
        lambda root, label, ref, inc, exc, _: code_libs.scan(root, label, ref, inc, exc),
    ),
)


@dataclass
class TextRead:
    findings: list[FindingIn] = field(default_factory=list)
    scanners: dict[str, str] = field(default_factory=dict)
    parts: list[Any] = field(default_factory=list)
    # The mobile frameworks found in the tree, for Inventory's tech stack.
    mobile: list[dict[str, str]] = field(default_factory=list)
    # Source files the readers read, per language (the mobile reader's Swift and Objective-C),
    # so the pattern scan stops naming them as not read.
    languages: dict[str, int] = field(default_factory=dict)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open issue this read didn't report must stay open (its file wasn't read)."""
        return any(part.keep_open(check_id, evidence) for part in self.parts)

    def unread(self) -> dict[str, int]:
        """Per reader, how many files it left out or couldn't read (only those with any)."""
        names = [name for name, _ in READERS]
        counts = {n: len(getattr(p, "unread", ())) for n, p in zip(names, self.parts, strict=False)}
        return {name: n for name, n in counts.items() if n}


def read(
    root: Path,
    label: str,
    ref: str,
    include: list[str],
    exclude: list[str],
    already: list[FindingIn] | None = None,
) -> TextRead:
    """Run every reader over the files under root. label and ref name the code in locations;
    already is what other scanners found in this run."""
    out = TextRead()
    for name, scan in READERS:
        part = scan(root, label, ref, include, exclude, [*(already or []), *out.findings])
        out.findings += part.findings
        out.scanners[name] = part.status
        out.parts.append(part)
        out.mobile += getattr(part, "stack", [])
        langs = getattr(part, "languages", None)
        for lang, n in (langs if isinstance(langs, dict) else {}).items():
            out.languages[lang] = out.languages.get(lang, 0) + n
    return out
