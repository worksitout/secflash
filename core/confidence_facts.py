"""What the confidence rules read off one finding: its evidence fields, read defensively (an old
scan may have stored another shape), the kind of file it is in (test, example, script, docs,
generated or development) and the words a rule's reason is filled with.
Uses: core.repo_scope, core.secret_places. Used by: core.confidence, core.confidence_rules.
"""

import re
from typing import Any

from core.repo_scope import (
    DEFAULT_REPO_EXCLUDE,
    DEV_FILE_PATTERNS,
    helper_folder,
    helper_words,
    path_in_scope,
)
from core.scope import parse_patterns
from core.secret_places import places

MAX_WORD = 120
_GENERATED = ["node_modules", "vendor", "dist", "build", ".next", "generated", "*.min.js"]
_TESTS = [p for p in parse_patterns(DEFAULT_REPO_EXCLUDE) if p not in _GENERATED]
_TESTS += ["e2e", "cypress", "playwright", "spec", "specs", "test_*.py", "*_test.*", "conftest.py"]
_TESTS += ["tests.py"]  # Django's own name for an app's test module (app/tests.py)
_EXAMPLE_FOLDER = re.compile(r"(?i)(?:^|/)(?:examples?|samples?|demos?)/")
_EXAMPLE_NAME = re.compile(r"(?i)(?:^|[._-])(?:template|example|sample)(?:$|[._-])")
_DOC_FILE = re.compile(r"(?i)\.(?:md|mdx|markdown|rst|adoc)$")
_DOCS_DIR = re.compile(r"(?i)(?:^|/)docs?/")
_ZAP_LEVELS = {"1": "low", "2": "medium", "3": "high", "4": "confirmed"}


def in_docs(path: str) -> bool:
    """Documentation: a docs file (.md, .rst, ...) or any file in a docs folder. The one
    definition for both the confidence reason and how low a key's shape-only match is rated
    (worker.jobs.secret_triage.in_docs), so the two can't disagree."""
    p = path.replace("\\", "/").lstrip("/")
    return bool(_DOC_FILE.search(p) or _DOCS_DIR.search(p))


def place_kind(path: str) -> str:
    """What kind of file this is when it is not part of what ships, in words that finish
    "It is in <file>, ..."; "" for an ordinary file of the app."""
    p = path.replace("\\", "/").lstrip("/")
    if not p:
        return ""
    if not path_in_scope(p, [], _TESTS):
        return "a test file"
    if not path_in_scope(p, [], list(DEV_FILE_PATTERNS)):
        return "a development file"
    if not path_in_scope(p, [], _GENERATED):
        return "a generated or vendored file"
    if _EXAMPLE_FOLDER.search(p) or _EXAMPLE_NAME.search(p.rsplit("/", 1)[-1]):
        return "an example file"
    if _DOC_FILE.search(p):
        return "a documentation file"
    if _DOCS_DIR.search(p):  # a build script or example code next to the docs, not docs itself
        return "a file in a docs folder"
    return "a helper script" if helper_folder(p) else ""


class Facts:
    """One finding as the rules see it."""

    def __init__(
        self,
        check_id: str,
        severity: str,
        evidence: dict[str, Any] | None,
        category: str = "",
        source: str = "",
        location: str = "",
    ) -> None:
        self.check_id = check_id
        self.severity = str(severity or "")
        self.evidence: dict[str, Any] = evidence if isinstance(evidence, dict) else {}
        self.category = str(category or "")
        self.source = str(source or "")
        self.location = str(location or "")

    def flag(self, key: str) -> bool:
        return self.evidence.get(key) is True

    def text(self, key: str) -> str:
        value = self.evidence.get(key)
        return value[:MAX_WORD] if isinstance(value, str) else ""

    def items(self, key: str) -> list[Any]:
        value = self.evidence.get(key)
        return value if isinstance(value, list) else []

    def number(self, key: str) -> float:
        value = self.evidence.get(key)
        return float(value) if isinstance(value, int | float) and value is not True else 0.0

    @property
    def files(self) -> list[str]:
        """The repo files the finding is in: each place of a key, else its one file."""
        found = [str(p["file"]) for p in places(self.evidence) if isinstance(p.get("file"), str)]
        return found or ([self.text("lockfile")] if self.text("lockfile") else [])

    @property
    def place(self) -> str:
        """The kind of file, when every file the finding is in is outside what ships."""
        kinds = [place_kind(f) for f in self.files]
        return kinds[0] if kinds and all(kinds) else ""

    @property
    def has_flow(self) -> bool:
        """A stored path of request data to the dangerous call, with at least one step."""
        return any(
            isinstance(flow, dict) and isinstance(flow.get("steps"), list) and flow["steps"]
            for flow in self.items("flows")
        )

    @property
    def zap_confidence(self) -> str:
        """ZAP's own confidence as a word: low, medium, high or confirmed; "" when not stored."""
        raw = str(self.evidence.get("confidence") or "").strip().lower()
        return _ZAP_LEVELS.get(raw, raw if raw in _ZAP_LEVELS.values() else "")

    @property
    def zap_attacked(self) -> bool:
        """Found by an attack request, not by reading answers (core.checks.zap_needs_active)."""
        scan_type = self.evidence.get("scan_type")
        if scan_type is not None:
            return scan_type != "passive"
        return self.evidence.get("mode") == "full"

    def words(self) -> dict[str, str]:
        """The words a rule's reason may name. Every one is there, so no reason can fail."""
        files = self.files
        imported = self.items("imported_in")
        first = imported[0] if imported and isinstance(imported[0], str) else ""
        needed = self.items("needed_by")
        needed_by = needed[0] if needed and isinstance(needed[0], str) else ""
        with_mail = int(self.number("with_mail"))
        return {
            "file": files[0][:MAX_WORD] if files else "the repo",
            "place": self.place or "outside what ships",
            "helper": helper_words(self.evidence.get("helper_kind"))[1],
            "lockfile": self.text("lockfile") or "the lockfile",
            "imported_in": first[:MAX_WORD] or "your code",
            "needed_by": needed_by[:MAX_WORD] or "another package",
            "rule": (self.text("rule") or self.check_id.rpartition(".")[2]).replace("-", " "),
            "with_mail": f"{with_mail} of them" if with_mail else "some",
            "from_registry": str(int(self.number("from_registry")) or "some"),
            "list": self.text("list") or "URLhaus",
        }
