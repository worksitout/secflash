"""Tests for what the pattern scan says it did not read: source in a language no pattern tool
covers is counted and named in the scanners notes, so a clean result is not read as "checked"
(every language the scan meets is read today, so stand-in languages are listed for the test);
ERB, Blade, Twig and Phoenix's HEEx views go to our own line rules; Ruby, PHP and Elixir source
is read
(by Opengrep) and no longer named, and neither is C# (Opengrep and our own line rules read it,
the line rules also its Razor views) or Rust; and the per-language file cap is high enough for
a large repo.
Uses: worker.jobs.code_patterns, code_patterns.tools. Used by: pytest.
"""

from pathlib import Path

import pytest

from core.scan_notes import code_scan_notes
from worker.jobs import code_patterns
from worker.jobs.code_patterns import files, tools

# Languages no pattern tool reads, invented for these tests: the real list is empty today.
UNREAD = {"Fortran": (".f90",), "COBOL": (".cob",)}


@pytest.fixture(autouse=True)
def _unread_languages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "OTHER_LANGS", UNREAD)


def test_languages_no_tool_reads_are_named_as_not_looked_at(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(1200):
        (tmp_path / f"page{i}.f90").write_text("x = 1\n")
    for i in range(2):  # too few to call a language of the repo
        (tmp_path / f"View{i}.cob").write_text("x\n")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "Lib.cob").write_text("x\n")  # out of scope: not counted
    (tmp_path / "app.py").write_text("x = 1\n")
    got = tools.collect(tmp_path, [], ["vendor"])
    assert got.uncovered == {"Fortran": 1200, "COBOL": 2}
    assert got.files["python"] == ["app.py"]
    for run in ("run_bandit", "run_opengrep"):
        monkeypatch.setattr(code_patterns, run, lambda *a, **k: tools.RunOut())
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], ["vendor"], tmp_path)
    assert out.scanners[code_patterns.NOT_CHECKED] == (
        "1,200 Fortran files weren't looked at: no pattern tool reads these languages"
    )
    assert out.stats["uncovered"] == {"Fortran": 1200}
    # A repo of covered languages only gets no such line.
    for f in [*tmp_path.glob("*.cob"), *tmp_path.glob("*.f90")]:
        f.unlink()
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], ["vendor"], tmp_path)
    assert code_patterns.NOT_CHECKED not in out.scanners


def test_two_languages_read_as_a_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for ext, n in (("f90", 9), ("cob", 5)):
        for i in range(n):
            (tmp_path / f"f{i}.{ext}").write_text("x\n")
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert out.scanners[code_patterns.NOT_CHECKED].startswith(
        "9 Fortran and 5 COBOL files weren't looked at"
    )


def test_ruby_php_and_elixir_are_read_and_so_are_their_templates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The three languages go to Opengrep and are not in the "not checked" note any more. ERB,
    Blade and HEEx views are handed to our own line rules only, and a Blade file must not count
    as PHP."""
    names = {
        "app/controllers/users_controller.rb": "ruby",
        "lib/tasks/import.rake": "ruby",
        "public/index.php": "php",
        "lib/shop_web/page_controller.ex": "elixir",
        "mix.exs": "elixir",
    }
    for rel in names:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n")
    for folder, ending, n in (
        ("app/views", "html.erb", 7),
        ("resources/views", "blade.php", 6),
        ("lib/shop_web/live", "html.heex", 5),
    ):
        (tmp_path / folder).mkdir(parents=True, exist_ok=True)
        for i in range(n):
            (tmp_path / folder / f"page{i}.{ending}").write_text("<p>x</p>\n")
    # Test folders are out of scope by default: a fixture there is neither read nor counted.
    (tmp_path / "spec").mkdir()
    (tmp_path / "spec" / "users_spec.rb").write_text("x\n")
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "page_test.exs").write_text("x\n")
    got = tools.collect(tmp_path, [], ["spec", "test"])
    for lang in ("ruby", "php", "elixir"):
        want = sorted(rel for rel, name in names.items() if name == lang)
        assert sorted(got.files[lang]) == want
    assert got.uncovered == {}
    assert len(got.views) == 18
    assert all(f.endswith((".erb", ".blade.php", ".heex")) for f in got.views)
    assert files.language("resources/views/home.blade.php") is None
    assert files.view_file("resources/views/home.blade.php")
    assert files.other_language("resources/views/home.blade.php") is None

    handed: list[str] = []

    def fake(root: Path, todo: list[str], work: Path) -> tools.RunOut:
        handed.extend(todo)
        return tools.RunOut()

    monkeypatch.setattr(code_patterns, "run_opengrep", fake)
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], ["spec", "test"], tmp_path)
    assert sorted(handed) == sorted(names)
    assert out.scanners["opengrep"].startswith("ran on 5 files")
    assert out.stats["files"] | {"ruby": 2, "php": 1, "elixir": 2} == out.stats["files"]
    assert code_patterns.NOT_CHECKED not in out.scanners
    notes = code_scan_notes({"patterns": out.stats})
    assert not any(word in note for note in notes for word in ("Ruby", "PHP", "Elixir", "EEx"))


def test_csharp_and_razor_are_read_and_generated_code_is_not(tmp_path: Path) -> None:
    """C# goes to our own line rules and is no longer named as not looked at; Razor, Blazor and
    Web Forms files go to the view rules; code a tool wrote is neither read nor counted."""
    names = [
        "Shop/Program.cs",
        "Shop/Controllers/HomeController.cs",
        "Shop/Pages/Comment.aspx.cs",
        "Shop/Views/Home/Index.cshtml",
        "Shop/Components/Search.razor",
        "Shop/Pages/Comment.aspx",
        "Shop/Pages/Comment.aspx.designer.cs",
        "Shop/Migrations/ShopContextModelSnapshot.cs",
        "Shop/Migrations/20240101_Init.Designer.cs",
        "Shop/Generated/Routes.g.cs",
    ]
    for rel in names:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n")
    got = tools.collect(tmp_path, [], [])
    assert sorted(got.files["csharp"]) == sorted(names[:3])
    assert sorted(got.views) == sorted(names[3:6])
    assert got.uncovered == {} and files.other_language("Shop/Program.cs") is None
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert out.scanners["sfrules"] == "ran on 6 files: 0 found"
    assert code_patterns.NOT_CHECKED not in out.scanners
    assert out.stats["files"]["csharp"] == 3
    # A repo without any file of these languages names C# among them, with no KeyError.
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "main.go").write_text("package main\n")
    alone = code_patterns.scan(tmp_path / "other", "me/shop", "abc", [], [], tmp_path)
    assert alone.scanners["sfrules"] == (
        "no Python, JavaScript/TypeScript, Ruby, PHP, Java/Kotlin, C#, Rust, Shell, Perl, C/C++, "
        "Dart, Scala, Lua, Solidity, VB.NET, F#, Apex, Swift, Groovy or PowerShell files"
    )


def test_a_repo_with_none_of_opengreps_languages_names_them_all(tmp_path: Path) -> None:
    (tmp_path / "report.pl").write_text("print 1;\n")
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert out.scanners["opengrep"] == (
        "no Python, JavaScript/TypeScript, Ruby, PHP, Elixir, C#, Rust, C/C++, Dart, Scala, Lua, "
        "VB.NET, Clojure, Apex, Swift, Crystal, R, Go or Java/Kotlin files"
    )


def test_csharp_source_goes_to_opengrep_as_well_and_views_do_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C# has two readers: Opengrep follows request data, our line rules read the switches.
    Razor views are not C#: only the line rules get them."""
    names = ["Shop/Controllers/HomeController.cs", "Shop/Services/Mailer.cs"]
    for rel in [*names, "Shop/Views/Home/Index.cshtml", "Shop/Routes.g.cs"]:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n")
    handed: list[str] = []

    def fake(root: Path, todo: list[str], work: Path) -> tools.RunOut:
        handed.extend(todo)
        return tools.RunOut()

    monkeypatch.setattr(code_patterns, "run_opengrep", fake)
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert sorted(handed) == names
    assert out.scanners["opengrep"].startswith("ran on 2 files")
    assert out.scanners["sfrules"] == "ran on 3 files: 0 found"


def test_rust_goes_to_opengrep_and_the_line_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rust has two readers, like C#: Opengrep follows request data, our line rules read the
    switches. It is no longer named as not looked at."""
    names = ["src/main.rs", "src/routes/users.rs"]
    for rel in names:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("fn main() {}\n")
    got = tools.collect(tmp_path, [], [])
    assert sorted(got.files["rust"]) == names and got.uncovered == {}
    assert files.other_language("src/main.rs") is None
    handed: list[str] = []

    def fake(root: Path, todo: list[str], work: Path) -> tools.RunOut:
        handed.extend(todo)
        return tools.RunOut()

    monkeypatch.setattr(code_patterns, "run_opengrep", fake)
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert sorted(handed) == names
    assert out.scanners["sfrules"] == "ran on 2 files: 0 found"
    assert code_patterns.NOT_CHECKED not in out.scanners and out.stats["files"]["rust"] == 2


def test_pattern_file_cap_covers_a_large_repo() -> None:
    assert tools.MAX_FILES == 6000
