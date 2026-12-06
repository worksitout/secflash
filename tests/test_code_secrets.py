"""Tests for one finding per leaked key: leaks with the same rule and key id are one finding that
lists its places, a leak whose key couldn't be read stays its own, the worst place decides the
severity and text, places out of the scan scope are left out, and the key id is an HMAC with the
install's key (never the key). Also the text outputs that print a key's places.

Uses: worker.jobs (code_secrets, code_scan, secret_head, github_issue_text), core.secret_places,
app.security.crypto, app.services.report_rows, app.mcptools.export, git. Used by: pytest.
"""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from app.mcptools.export import to_markdown
from app.models import Finding
from app.security.crypto import keyed_id
from app.services.report_rows import evidence_text
from core.secret_places import file_lines, place_lines, places_count, shown_place
from worker.jobs import code_scan, code_secrets, secret_head
from worker.jobs.github_issue_text import where

REPO = "me/shop"
C1, C2 = "a" * 40, "b" * 40
K1, K2 = "1111aaaa2222bbbb", "3333cccc4444dddd"


def leak(
    file: str, line: int = 1, commit: str = C1, rule: str = "openai-api-key", date: str = ""
) -> dict[str, Any]:
    return {
        "RuleID": rule,
        "File": file,
        "Commit": commit,
        "StartLine": line,
        "EndLine": line,
        "Date": date or "2026-01-01T00:00:00Z",
        "Match": "REDACTED",
        "Secret": "REDACTED",
        "Email": "dev@example.com",
    }


def test_one_key_in_four_places_is_one_finding_and_two_keys_are_two() -> None:
    report = [
        leak("src/ai.ts", 3),
        leak("src/ai.ts", 9),
        leak("src/ai.ts", 20),
        leak("src/ai.ts", 31),
        leak(".env.example", 2),
        leak("scripts/seed.ts", 5),
        leak("docs/setup.md", 12),
    ]
    ids = [K1, K1, K1, K1, K2, K2, K2]
    one, two = code_secrets.gitleaks_findings(report, REPO, [True] * 7, None, ids)
    assert one.check_id == two.check_id == "code.secret.openai-api-key"
    assert one.location == f"{REPO}#key:{K1}" and two.location == f"{REPO}#key:{K2}"
    assert one.title == "A openai-api-key was committed in 4 places"
    assert one.evidence["places_count"] == 4 and len(one.evidence["places"]) == 4
    assert [p["line"] for p in one.evidence["places"]] == [3, 9, 20, 31]
    assert two.evidence["places_count"] == 3
    # The old keys are still there, from the primary place, so readers of evidence["file"] work.
    assert one.evidence["file"] == "src/ai.ts" and one.evidence["rule"] == "openai-api-key"
    assert one.evidence["link"] == f"https://github.com/{REPO}/blob/{C1}/src/ai.ts#L3"
    assert set(one.evidence["places"][0]) == {
        "file", "line", "commit", "date", "link", "in_newest_commit",
    }  # fmt: skip
    assert "dev@example.com" not in json.dumps([one.model_dump(), two.model_dump()])


def test_one_place_names_the_file_and_the_same_place_counts_once() -> None:
    report = [leak("config.js", 2), leak("config.js", 2)]
    (f,) = code_secrets.gitleaks_findings(report, REPO, [False, False], None, [K1, K1])
    assert f.title == "A openai-api-key was committed in config.js"
    assert f.location == f"{REPO}#key:{K1}"
    assert f.evidence["places_count"] == 1 and len(f.evidence["places"]) == 1
    # The same key under another rule is another finding.
    report = [leak("config.js", 2), leak("config.js", 2, rule="generic-api-key")]
    assert len(code_secrets.gitleaks_findings(report, REPO, None, None, [K1, K1])) == 2


def test_a_key_that_could_not_be_read_stays_its_own_finding() -> None:
    report = [leak("a.js", 1), leak("b.js", 2), leak("c.js", 3), leak("d.js", 4)]
    out = code_secrets.gitleaks_findings(
        report, REPO, [True, None, None, True], None, [K1, None, None, K1]
    )
    assert [f.location for f in out] == [
        f"{REPO}#key:{K1}",
        f"{REPO}/b.js#{C1[:12]}:2",
        f"{REPO}/c.js#{C1[:12]}:3",
    ]
    assert out[0].evidence["places_count"] == 2
    assert "places" not in out[1].evidence and out[1].title.endswith("committed in b.js")
    # No ids at all (the old call): one per leak, as before.
    assert len(code_secrets.gitleaks_findings(report, REPO)) == 4
    # A match judged not a secret is in no finding.
    out = code_secrets.gitleaks_findings(
        report, REPO, None, [None, None, None, "placeholder"], [K1] * 4
    )
    assert out[0].evidence["places_count"] == 3


def test_the_worst_place_decides() -> None:
    report = [
        leak("old.js", 1, C1, date="2026-03-01T00:00:00Z"),
        leak("live.js", 7, C2, date="2026-01-01T00:00:00Z"),
        leak("older.js", 4, C1, date="2025-01-01T00:00:00Z"),
    ]
    ids = [K1, K1, K1]
    (f,) = code_secrets.gitleaks_findings(report, REPO, [False, True, False], None, ids)
    assert f.severity == "critical" and "still in this file" in f.summary
    assert "remove it from the file" in f.fix and f.evidence["in_newest_commit"] is True
    # The primary place is the one still in the newest commit; the rest newest first.
    assert f.evidence["file"] == "live.js" and f.evidence["commit"] == C2[:12]
    assert [p["file"] for p in f.evidence["places"]] == ["live.js", "old.js", "older.js"]
    assert [p["in_newest_commit"] for p in f.evidence["places"]] == [True, False, False]
    # Only in history everywhere: the newest place leads, and the fix is "rotate".
    (past,) = code_secrets.gitleaks_findings(report, REPO, [False] * 3, None, ids)
    assert past.evidence["file"] == "old.js" and past.evidence["in_newest_commit"] is False
    assert past.severity == "critical" and "optional" in past.fix
    # One place couldn't tell: the worse text, and no claim either way.
    (unknown,) = code_secrets.gitleaks_findings(report, REPO, [False, None, False], None, ids)
    assert "in_newest_commit" not in unknown.evidence and "Revoke it" in unknown.fix
    # The generic rule never goes above medium, also grouped.
    generic = [leak("a.js", 1, rule="generic-api-key"), leak("b.js", 1, rule="generic-api-key")]
    (g,) = code_secrets.gitleaks_findings(generic, REPO, [True, False], None, [K1, K1])
    assert g.severity == "medium" and "generic pattern" in g.summary


def test_places_out_of_scope_are_left_out() -> None:
    def in_scope(file: str) -> bool:
        return not file.startswith("tests/")

    report = [leak("src/a.ts", 1), leak("tests/a.test.ts", 4), leak("tests/b.test.ts", 9)]
    (f,) = code_secrets.gitleaks_findings(report, REPO, [True] * 3, None, [K1] * 3, in_scope)
    assert f.evidence["places_count"] == 1 and f.title.endswith("committed in src/a.ts")
    assert code_scan.in_scope(f.evidence, [], ["tests/**"])
    # Every place out of scope: the finding keeps them, and the scan drops it as out of scope.
    (out,) = code_secrets.gitleaks_findings(report[1:], REPO, [True] * 2, None, [K1] * 2, in_scope)
    assert out.evidence["places_count"] == 2
    assert not code_scan.in_scope(out.evidence, [], ["tests/**"])
    # A stored finding is out of scope only when every one of its places is.
    mixed = {
        "file": "tests/a.test.ts",
        "places": [{"file": "tests/a.test.ts"}, {"file": "src/a.ts"}],
    }
    assert code_scan.in_scope(mixed, [], ["tests/**"])
    assert not code_scan.in_scope({"file": "tests/a.test.ts"}, [], ["tests/**"])
    assert code_scan.in_scope({"lockfile": "package-lock.json"}, [], ["tests/**"])


def test_the_list_of_places_is_capped_and_the_count_is_not() -> None:
    report = [leak("big.js", n) for n in range(1, 31)]
    (f,) = code_secrets.gitleaks_findings(report, REPO, None, None, [K1] * 30)
    assert len(f.evidence["places"]) == 20 and f.evidence["places_count"] == 30
    assert f.title == "A openai-api-key was committed in 30 places"
    # The scan keeps every place until it has matched them against stored rows, then cuts.
    (full,) = code_secrets.gitleaks_findings(report, REPO, None, None, [K1] * 30, cap=None)
    assert len(full.evidence["places"]) == 30
    (cut,) = code_secrets.cap_places([full])
    assert cut.evidence == f.evidence
    assert place_lines(f.evidence)[-1] == "10 more places not listed"
    assert places_count(f.evidence) == 30


def test_key_id_is_keyed_and_never_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    key = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0"
    a = keyed_id(key, "leaked-key")
    assert a is not None and len(a) == 16 and int(a, 16) >= 0
    assert a == keyed_id(key, "leaked-key")  # the same key, the same id
    assert a != keyed_id(key + "x", "leaked-key") and a != keyed_id(key, "other")
    assert key not in a and a not in key
    # Another install's key gives another id; with no install key there is no id at all.
    from core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "secflash_secret_key", "another-install")
    assert keyed_id(key, "leaked-key") not in (None, a)
    monkeypatch.setattr(settings, "secflash_secret_key", "")
    assert keyed_id(key, "leaked-key") is None


TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
OTHER = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


def test_the_same_key_read_from_the_repo_gets_the_same_id(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "r"
    repo.mkdir()
    _git("init", "-q", "-b", "main", cwd=repo)
    _git("config", "user.email", "dev@example.com", cwd=repo)
    _git("config", "user.name", "Dev", cwd=repo)
    (repo / "config.js").write_text(f'// config\nconst t = "{TOKEN}";\nconst u = "{TOKEN}";\n')
    (repo / "other.js").write_text(f'const k = "{TOKEN}";\n')
    (repo / "third.js").write_text(f'const k = "{OTHER}";\n')
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "first", cwd=repo)
    sha = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    (repo / "other.js").write_text("const k = process.env.K;\n")
    _git("commit", "-qam", "second", cwd=repo)

    def gh(file: str, line: int) -> dict[str, Any]:
        return leak(file, line, sha, rule="github-pat")

    report = [gh("config.js", 2), gh("config.js", 3), gh("other.js", 1), gh("third.js", 1)]
    report.append(gh("missing.js", 1))  # can't be read back
    read = secret_head.read_all(repo, report)
    assert read[0].key_id and read[0].key_id == read[1].key_id == read[2].key_id
    assert read[3].key_id and read[3].key_id != read[0].key_id
    assert read[4] == secret_head.UNREAD
    assert [r.in_head for r in read] == [True, True, False, True, None]
    # The old shape still answers the same.
    assert secret_head.inspect_all(repo, report)[2] == (False, None)
    found = code_secrets.gitleaks_step(REPO, repo)(json.dumps(report))
    # By file and line, whatever order the report came in: config.js, missing.js, third.js.
    assert [f.evidence.get("places_count") for f in found] == [3, None, 1]
    assert found[0].title == "A github-pat was committed in 3 places"
    assert found[1].location == f"{REPO}/missing.js#{sha[:12]}:1"
    stored = json.dumps([f.model_dump() for f in found])
    assert TOKEN not in stored and OTHER not in stored


def _grouped() -> Any:
    report = [
        leak("src/ai.ts", 3, C2, date="2026-02-01T10:00:00Z"),
        leak("docs/setup.md", 12, C1, date="2026-01-01T10:00:00Z"),
    ]
    (f,) = code_secrets.gitleaks_findings(report, REPO, [True, False], None, [K1, K1])
    return f


def test_text_outputs_list_the_places() -> None:
    f = _grouped()
    assert shown_place(f.location, f.evidence) == "me/shop/src/ai.ts"
    assert (
        shown_place("me/shop/src/ai.ts#abc:3", {"file": "src/ai.ts"}) == "me/shop/src/ai.ts#abc:3"
    )
    lines = place_lines(f.evidence)
    assert lines == [
        f"src/ai.ts:3 · commit {C2[:12]} · 2026-02-01 · still in the newest commit",
        f"docs/setup.md:12 · commit {C1[:12]} · 2026-01-01 · only in the history",
    ]
    row = Finding(check_id=f.check_id, source="code_scan", location=f.location, evidence=f.evidence)
    text = evidence_text(row)
    assert "places (2):" in text and "  " + lines[1] in text and "places_count" not in text
    assert where(row) == "me/shop/src/ai.ts and 1 more place"
    report = {
        "app": {"name": "Shop", "repo": REPO},
        "scan": {"id": 1},
        "scores": {},
        "fix_first": [],
        "fixed_in_scan": [],
        "open": [
            {
                "severity": "critical",
                "title": f.title,
                "category": "code",
                "location": f.location,
                "evidence": f.evidence,
            }
        ],
    }
    md = to_markdown(report)
    assert "`me/shop/src/ai.ts`" in md and "#key:" not in md
    assert "Found in 2 places:" in md and f"- {lines[0]}" in md
    # A key in one place prints as before: no list.
    (single,) = code_secrets.gitleaks_findings([leak("a.js", 1)], REPO, [True], None, [K1])
    assert place_lines(single.evidence) == []
    row = Finding(check_id=single.check_id, source="code_scan", location=single.location)
    row.evidence = single.evidence
    assert "places" not in evidence_text(row) and where(row) == "me/shop/a.js"


def test_every_code_finding_gives_its_places_as_file_and_line() -> None:
    """For exports (score round 4: DVWA's grouped stored-XSS finding listed no lines): a pattern
    finding's `places` is a count and its lines are in `lines`; a key's places are a list."""
    pattern = {"file": "dvwa/page.php", "line": 388, "lines": [388, 625], "places": 2}
    assert file_lines(pattern) == ["dvwa/page.php:388", "dvwa/page.php:625"]
    (key,) = code_secrets.gitleaks_findings(
        [leak("a.js", 1), leak("b.js", 4)], REPO, [True, True], None, [K1, K1]
    )
    assert sorted(file_lines(key.evidence)) == ["a.js:1", "b.js:4"]
    assert file_lines({"file": "Dockerfile"}) == ["Dockerfile"]
    assert file_lines(None) == []
