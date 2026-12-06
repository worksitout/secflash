"""Tests for the copied JavaScript library check of the code scan (worker.jobs.code_libs): the
pinned retire.js data file, which files are flagged (an old version by file name, by the comment
at the top, by content in a file named after the library) and which are not (a fixed version, a
file that only mentions the name, a minified app bundle with the library inside, a folder name
that is not a version, a file out of scope), the time limit on the patterns, and a served
vendor folder kept through the whole code scan job (run_code_scan with its tools stubbed). The
sample files are a few lines written here, never library code. No database.

Uses: worker.jobs.code_libs (and guard, match), worker.jobs.security.retire, worker.jobs.code_text,
worker.jobs.code_scan, worker.jobs.code_scope, core.codes, core.confidence_rules, core.scan_notes,
core.repo_scope. Used by: pytest.
"""

import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.codes import resolve
from core.confidence_rules import KINDS
from core.findings import Severity
from core.repo_scope import DEFAULT_REPO_EXCLUDE, parse_repo_patterns, served_vendor
from core.scan_notes import READER_NAMES
from worker.jobs import code_libs, code_scan, code_scope, code_text
from worker.jobs.code_libs import guard, match
from worker.jobs.code_source import Source
from worker.jobs.security import retire

REPO, SHA = "me/shop", "abc123def4567890"
EXCLUDE = parse_repo_patterns(DEFAULT_REPO_EXCLUDE)
OLD_BANNER = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n"
NEW_BANNER = "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors */\n"
BODY = "!function(a,b){b(a)}(window,function(a){return a});\n"
FILLER = "var a0=function(){return 0};" * 200  # one long line, well past the top of the file


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return tmp_path


def _scan(root: Path, exclude: list[str] | None = None) -> code_libs.LibScan:
    return code_libs.scan(root, REPO, SHA, [], EXCLUDE if exclude is None else exclude)


def _problems(res: code_libs.LibScan) -> dict[str, dict]:
    return {f.evidence["file"]: f.evidence for f in res.findings if f.severity != Severity.ok}


def test_the_data_file_is_the_pinned_one() -> None:
    data = retire.REPO_FILE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == retire.DATA_SHA256
    readme = (retire.REPO_FILE.parent / "README.md").read_text(encoding="utf-8")
    assert retire.DATA_COMMIT in readme and retire.DATA_SHA256 in readme
    assert (retire.REPO_FILE.parent / "NOTICE.md").is_file()  # Apache-2.0: the notice ships too


def test_old_copies_are_found_by_name_by_top_comment_and_by_content(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {
            # The file name carries the version; the content says nothing.
            "public/js/jquery-1.12.4.min.js": BODY,
            # A plain name, but the file opens with the library's own comment.
            "static/lib/jq.js": OLD_BANNER + BODY,
            # Named after the library; the version only shows far into the file.
            "web/assets/jquery.min.js": FILLER + 'k.fn=k.prototype={jquery:"1.12.4"};\n',
            "app/assets/bootstrap.js": "/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */\n",
        },
    )
    res = _scan(root)
    found = _problems(res)
    assert set(found) == {
        "public/js/jquery-1.12.4.min.js",
        "static/lib/jq.js",
        "web/assets/jquery.min.js",
        "app/assets/bootstrap.js",
    }
    assert found["public/js/jquery-1.12.4.min.js"]["recognised_by"] == "filename"
    assert found["static/lib/jq.js"]["recognised_by"] == "top"
    assert found["web/assets/jquery.min.js"]["recognised_by"] == "content"
    one = next(f for f in res.findings if f.evidence["file"] == "static/lib/jq.js")
    assert one.check_id == "code.jslib.jquery" and resolve(one.check_id).code == "SF-SEC-780"
    assert one.severity == Severity.medium and one.category == "code"
    assert one.location == "me/shop/static/lib/jq.js#jquery"
    assert one.evidence["version"] == "1.12.4" and one.evidence["package"] == "jquery"
    assert one.evidence["fixed_in"] and retire.version_lt("1.12.4", one.evidence["fixed_in"])
    assert any(c.startswith("CVE-") for c in one.evidence["cves"])
    assert one.evidence["link"].endswith("/blob/abc123def4567890/static/lib/jq.js")
    assert one.evidence["fixed_in"] in one.fix and "delete it" in one.fix
    assert res.status.startswith("ran: 4 files looked at, 4 libraries recognised, 4 found")
    assert not res.unread


def test_a_fixed_version_is_recognised_and_passes(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {
            "public/js/jquery-3.7.1.min.js": NEW_BANNER + BODY,
            # ".min" belongs to the file name: 3.7.1.min is not a version older than 3.7.1.
            "public/js/old/jquery-3.7.1.min.js": BODY,
            "public/js/jquery-3.7.1.slim.min.js": BODY,
        },
    )
    res = _scan(root)
    assert not _problems(res)
    assert {(lib["library"], lib["version"]) for lib in res.libraries} == {("jquery", "3.7.1")}
    (passed,) = res.findings
    assert passed.severity == Severity.ok and passed.check_id == "code.jslib.none"
    assert resolve(passed.check_id).code == "SF-SEC-780"


def test_what_must_not_be_flagged(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {
            # Only mentions the library, in comments and in an address.
            "src/jquery-loader.js": "// loads jQuery v1.12.4 from the CDN\n"
            'var src = "https://cdn.example/jquery/1.12.4/jquery-1.12.4.min.js";\n',
            "public/js/app.js": "// needs jQuery v1.12.4 (jquery-1.12.4.min.js)\nvar x = 1;\n",
            # The app's own bundle, minified, with the library somewhere inside it.
            "public/assets/app.min.js": FILLER
            + OLD_BANNER.strip()
            + 'k.fn=k.prototype={jquery:"1.12.4"};'
            + FILLER,
            "public/assets/main.8a1f3c.js": FILLER
            + '/*! Bootstrap v3.3.7 */var j={jquery:"1.12.4"}',
            # A folder name that starts with a digit is not a version.
            "3rdparty/jquery.js": "var plugin = 1;\n",
            # The app's own file with its own version in the name.
            "public/js/app-1.2.js": "var y = 2;\n",
        },
    )
    res = _scan(root)
    assert res.findings == [] and res.libraries == []
    assert res.status.startswith("ran: ") and res.status.endswith("0 libraries recognised, 0 found")


def test_a_repo_with_no_library_like_files_starts_no_matcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _repo(tmp_path, {"src/index.js": "export const a = 1;\n", "src/util.ts": "//\n"})
    monkeypatch.setattr(guard, "run", lambda *a: pytest.fail("the matcher was started"))
    res = _scan(root)
    assert res.findings == [] and res.status == "no copied JavaScript libraries"


def test_the_repo_scope_decides_which_files_are_read(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        {
            "vendor/jquery-1.12.4.min.js": BODY,
            "node_modules/jquery/dist/jquery-1.12.4.min.js": BODY,
            "public/jquery-1.12.4.min.js": BODY,
        },
    )
    assert set(_problems(_scan(root))) == {"public/jquery-1.12.4.min.js"}
    everything = _scan(root, parse_repo_patterns("node_modules"))
    assert set(_problems(everything)) == {
        "public/jquery-1.12.4.min.js",
        "vendor/jquery-1.12.4.min.js",
    }


def test_a_vendor_folder_among_the_served_files_is_read(tmp_path: Path) -> None:
    """public/assets/vendor holds copied libraries the site serves: the default scope's vendor
    (a package manager's folder) does not leave it out. An excluded folder above it still does."""
    root = _repo(
        tmp_path,
        {
            "client/public/assets/vendor/jquery/jquery.min.js": OLD_BANNER + BODY,
            "vendor/jquery-1.12.4.min.js": BODY,
            "test/public/vendor/jquery-1.12.4.min.js": BODY,
        },
    )
    assert set(_problems(_scan(root))) == {"client/public/assets/vendor/jquery/jquery.min.js"}


class _Tree(Source):
    """The code scan's files from a folder already on disk (no clone, no key scanner)."""

    label = REPO

    def __init__(self, files: dict[str, str]) -> None:
        self.files = files

    def fetch(self, dest: Path) -> tuple[Path, str]:
        return _repo(dest, self.files), SHA

    def secret_step(self, root, left_out, in_scope=None, validate=False):  # type: ignore[no-untyped-def]
        return ["betterleaks"], lambda raw: []


def _code_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str], exclude: str
) -> dict:
    """run_code_scan on a tree, with no database: the tools are not installed, the pattern scan
    is empty, and save() hands back what would be stored."""
    saved: dict = {}
    tmp_path.mkdir(parents=True)
    app = SimpleNamespace(id=1, parent_id=None, repo_include="", repo_exclude=exclude)
    ctx = SimpleNamespace(db=None, app=app, job=SimpleNamespace(payload={}), scan=None)
    monkeypatch.setattr(code_scan, "repo_source", lambda c: _Tree(files))
    monkeypatch.setattr(code_scan, "scratch", lambda: str(tmp_path))
    monkeypatch.setattr(code_scan, "run_tool", lambda cmd, ok_codes=(0, 1): None)
    monkeypatch.setattr(code_scan.scan_options, "key_checks", lambda db: False)
    monkeypatch.setattr(code_scan.scan_options, "deep_image_scans", lambda db: False)
    monkeypatch.setattr(code_scan.latest, "known_licences", lambda db: {})
    monkeypatch.setattr(code_scan.inventory, "exposure_keys", lambda db, i: (set(), set()))
    monkeypatch.setattr(code_scan.finding_adopt, "adopt_places", lambda *a: 0)
    monkeypatch.setattr(code_scan, "latest_result", lambda *a: None)
    monkeypatch.setattr(
        code_scan.code_patterns, "scan", lambda *a, **k: code_scan.code_patterns.PatternScan()
    )

    def save(ctx, source, kept, data, **kw):  # type: ignore[no-untyped-def]
        saved.update(kept=kept, data=data, **kw)

    monkeypatch.setattr(code_scan, "save", save)
    code_scan.run_code_scan(ctx)  # type: ignore[arg-type]
    return saved


SERVED = "client/public/assets/vendor/jquery/jquery.min.js"
PACKAGE_VENDOR = {
    "vendor/github.com/acme/ui/jquery-1.12.4.min.js": BODY,  # Go modules
    "vendor/components/jquery/jquery-1.12.4.min.js": BODY,  # PHP Composer
}


def test_a_served_vendor_library_is_reported_by_the_code_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the whole job, not the check alone: the scan's last scope filter (code_scope)
    keeps what the check read from a served vendor folder; a package manager's vendor folder at
    the root stays out, and so does an issue moved out of scope there."""
    files = {SERVED: OLD_BANNER + BODY, **PACKAGE_VENDOR}
    got = _code_scan(tmp_path / "w", monkeypatch, files, DEFAULT_REPO_EXCLUDE)
    libs = [f for f in got["kept"] if f.check_id.startswith("code.jslib.")]
    assert [f.evidence["file"] for f in libs] == [SERVED]
    assert got["data"]["scanners"]["copied libraries"].startswith("ran: 1 file looked at")
    assert not got["out_of_scope"](libs[0])
    assert got["data"]["scope"]["dev_files"] == 0
    go = libs[0].model_copy(update={"evidence": {"file": next(iter(PACKAGE_VENDOR))}})
    assert got["out_of_scope"](go)


def test_an_exclude_the_owner_added_still_hides_a_served_vendor_library(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {SERVED: OLD_BANNER + BODY}
    for own in ("client/public/assets/vendor", "/client/public", "jquery.min.js", "**/vendor"):
        got = _code_scan(
            tmp_path / own.strip("/*").replace("/", "_"),
            monkeypatch,
            files,
            DEFAULT_REPO_EXCLUDE + "\n" + own,
        )
        assert not [f for f in got["kept"] if f.check_id.startswith("code.jslib.")], own


def test_one_served_vendor_test_for_reading_and_reporting() -> None:
    assert served_vendor(SERVED, [], EXCLUDE)
    assert served_vendor("web/static/vendors/bootstrap.min.js", [], EXCLUDE)
    assert not served_vendor("vendor/components/jquery/jquery.min.js", [], EXCLUDE)
    assert not served_vendor("test/public/vendor/jquery.min.js", [], EXCLUDE)
    assert not served_vendor(SERVED, [], [*EXCLUDE, "client/public/assets/vendor"])
    assert not served_vendor(SERVED, ["server"], EXCLUDE)  # the include list still decides
    found = {"file": SERVED}
    assert code_scope.reported("code.jslib.jquery", found, [], EXCLUDE, [])
    # Only copied libraries: another kind of finding in that folder stays out.
    assert not code_scope.reported("code.pattern.xss", found, [], EXCLUDE, [])


def test_only_the_top_of_a_big_file_is_read(tmp_path: Path) -> None:
    far = "x" * (match.READ_BYTES + 10)
    root = _repo(tmp_path, {"public/jquery.min.js": far + 'k.fn=k.prototype={jquery:"1.12.4"};'})
    res = _scan(root)
    assert res.findings == [] and not res.unread


def test_versions_and_names() -> None:
    assert code_libs.clean_version("1.12.4.min") == "1.12.4"
    assert code_libs.clean_version("3.5.1.slim.min") == "3.5.1"
    assert code_libs.clean_version("3.0.0-rc1") == "3.0.0-rc1"
    assert code_libs.clean_version("3rdparty") is None
    assert code_libs.clean_version("2024-01") is None
    names = code_libs._names()
    assert code_libs.named_after("js/jquery-ui-1.12.1.min.js", names) >= {"jquery", "jquery-ui"}
    assert "moment.js" in code_libs.named_after("lib/moment.min.js", names)
    assert code_libs.named_after("src/myjquery.js", names) == set()
    # The live site's check shares the fix for ".min" in a file name.
    assert retire.detect("https://x/jquery-3.7.1.min.js", "") == [("jquery", "3.7.1")]


def test_it_has_a_confidence_kind_and_a_name_in_the_notes() -> None:
    kind = next(k for k in KINDS if "code.jslib.jquery".startswith(k.prefixes))
    assert kind.name == "JavaScript libraries copied into the repo"
    assert "copied libraries" in READER_NAMES


def test_a_file_the_patterns_are_slow_on_is_given_up_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stand-in matcher that never finishes one file: that file is left unread, the files after
    it are still looked at, and the old issue of the unread file stays open."""
    fake = tmp_path / "fake_match.py"
    fake.write_text(
        "import json, sys, time\n"
        "job = json.load(open(sys.argv[1]))\n"
        "out = open(sys.argv[2], 'a')\n"
        "def say(row):\n"
        "    out.write(json.dumps(row) + '\\n'); out.flush()\n"
        "say({'ready': True})\n"
        "for rel, _ in job['files']:\n"
        "    say({'start': rel})\n"
        "    if 'slow' in rel:\n"
        "        time.sleep(60)\n"
        "    say({'done': rel, 'seen': [{'library': 'jquery', 'version': '1.12.4',\n"
        "                                'how': 'filename', 'at': 0}]})\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(guard, "command", lambda: [sys.executable, "-I", str(fake)])
    monkeypatch.setattr(guard, "FILE_SECONDS", 0.5)
    root = _repo(
        tmp_path / "repo",
        {"a/jquery-1.0.1.js": BODY, "b/slow-1.0.1.js": BODY, "c/jquery-1.0.2.js": BODY},
    )
    res = _scan(root)
    assert res.unread == {"b/slow-1.0.1.js"}
    assert set(_problems(res)) == {"a/jquery-1.0.1.js", "c/jquery-1.0.2.js"}
    assert "1 not read" in res.status
    assert res.keep_open("code.jslib.jquery", {"file": "b/slow-1.0.1.js"})
    assert not res.keep_open("code.jslib.jquery", {"file": "a/jquery-1.0.1.js"})
    assert not res.keep_open("code.dependency", {"file": "b/slow-1.0.1.js"})


def test_a_matcher_that_breaks_leaves_everything_unread_and_passes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "broken.py"
    fake.write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
    monkeypatch.setattr(guard, "command", lambda: [sys.executable, "-I", str(fake)])
    root = _repo(tmp_path / "repo", {"public/jquery-3.7.1.min.js": NEW_BANNER})
    res = _scan(root)
    assert res.findings == [] and res.unread == {"public/jquery-3.7.1.min.js"}
    assert "stopped: failed" in res.status


def test_it_is_one_of_the_text_readers(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"public/js/jquery-1.12.4.min.js": OLD_BANNER + BODY})
    got = code_text.read(root, REPO, SHA, [], EXCLUDE)
    assert got.scanners["copied libraries"].startswith("ran: 1 file looked at, 1 library")
    assert [f.check_id for f in got.findings if f.check_id.startswith("code.jslib.")] == [
        "code.jslib.jquery"
    ]
    assert got.keep_open("code.jslib.jquery", {"file": "x.js"}) is False
