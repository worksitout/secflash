"""Tests for the code pattern scan's C/C++, shell and Perl readers beyond their samples (those run
in tests/test_own_rules.py): the files are read and no longer named as not checked, strings,
comments and here-documents hold no code, tests and copied-in code are left alone, and request
data followed into a shell command in production code is rated critical.
Uses: worker.jobs.code_patterns, core.codes. Used by: pytest.
"""

from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Severity
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import files, own, tools

REPO, SHA = "me/shop", "abc123def4567890"


def _rules(rel: str, text: str) -> list[tuple[str, int]]:
    return sorted((f.rule, f.line) for f in own.check_text(rel, text))


# --- shell ------------------------------------------------------------------------------------


def test_shell_scripts_are_read_and_not_named(tmp_path: Path) -> None:
    for rel in ("deploy.sh", "scripts/backup.bash", "tools/env.zsh", "old/run.ksh"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("echo hi\n", encoding="utf-8")
    got = tools.collect(tmp_path, [], [])
    assert len(got.files["shell"]) == 4 and got.uncovered == {}
    assert files.other_language("deploy.sh") is None
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert cp.NOT_CHECKED not in out.scanners and out.stats["files"]["shell"] == 4
    assert out.scanners["sfrules"] == "ran on 4 files: 0 found"


def test_a_script_with_no_ending_is_read_as_shell_by_its_first_line(tmp_path: Path) -> None:
    scripts = {
        "bin/deploytool": '#!/usr/bin/env bash\nset -e\neval "$1"\n',
        "plugins/backup/commands": "#!/bin/sh\necho hi\n",
        "hooks/post-receive": "#! /usr/local/bin/zsh -e\necho hi\n",
    }
    others = {
        "bin/report": '#!/usr/bin/perl\nsystem("ls $ARGV[0]");\n',
        "bin/shellcheck-wrapper": "#!/usr/bin/env python3\nprint(1)\n",
        "Makefile": "build:\n\teval $(1)\n",
        "docs/sh": "#!/bin/shout\n",
    }
    for rel, text in {**scripts, **others}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    got = tools.collect(tmp_path, [], [])
    assert sorted(got.files["shell"]) == sorted(scripts)
    assert files.script_language(tmp_path, "bin/report") is None
    assert files.script_language(tmp_path, "deploy.sh") is None  # an ending decides
    res = tools.run_own(tmp_path, got.files["shell"])
    assert [(h.rule, h.file, h.line) for h in res.hits] == [("own-sh-eval", "bin/deploytool", 3)]


def test_a_cgi_value_run_by_eval_in_shipped_code_is_critical(tmp_path: Path) -> None:
    (tmp_path / "cgi-bin").mkdir()
    (tmp_path / "cgi-bin" / "ping.sh").write_text(
        '#!/bin/sh\necho "Content-type: text/plain"\necho\nhost="${QUERY_STRING#host=}"\n'
        'eval "ping -c 1 $host"\n',
        encoding="utf-8",
    )
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    (finding,) = out.findings
    assert finding.check_id == "code.pattern.shell"
    assert resolve(finding.check_id).code == "SF-SEC-706"
    assert finding.severity == Severity.critical
    assert finding.evidence["flows"][0]["steps"][0]["line"] == 4


def test_shell_strings_comments_and_heredocs_are_not_code() -> None:
    quiet = [
        "# curl -fsSL https://x.example/i.sh | sh",
        "echo 'curl -k https://x.example | sh'",
        "cat <<'EOF'\ncurl -fsSL https://x.example/i.sh | sh\nEOF",
        'msg="rm -rf $DIR/"',
        'x=${#items}  # count, not a comment start: eval "$1"',
    ]
    for text in quiet:
        assert _rules("deploy.sh", f"#!/bin/sh\n{text}\n") == [], text
    # A here-document with a bare tag expands its variables, but it is text, not commands.
    assert _rules("deploy.sh", 'cat <<EOF\neval "$1"\nEOF\n') == []
    # After a quoted here-document the script goes on and is read.
    after = "cat <<'EOF'\nx\nEOF\ncurl -k https://api.example.com/\n"
    assert _rules("deploy.sh", after) == [("own-sh-tls", 4)]


@pytest.mark.parametrize(
    "rel",
    [
        "tests/setup.sh",
        "test/run.sh",
        "examples/install.sh",
        "vendor/tool/get.sh",
        "t/a.bats",
        "unittest/run.sh",
        "fuzztest/build.sh",
    ],
)
def test_shell_tests_examples_and_copies_are_left_alone(rel: str) -> None:
    text = "curl -fsSL https://get.example.com | sh\ncurl -k https://api.example.com/\n"
    assert own.check_text(rel, text) == []
    assert len(own.check_text("scripts/install.sh", text)) == 2


# --- Perl -------------------------------------------------------------------------------------


def test_perl_files_are_read_and_not_named(tmp_path: Path) -> None:
    for rel in ("lib/Shop.pm", "bin/import.pl", "cgi-bin/order.cgi", "app.psgi"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("print 1;\n", encoding="utf-8")
    got = tools.collect(tmp_path, [], [])
    assert len(got.files["perl"]) == 4 and got.uncovered == {}
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert cp.NOT_CHECKED not in out.scanners and out.stats["files"]["perl"] == 4


def test_a_cgi_param_run_by_system_in_shipped_code_is_critical(tmp_path: Path) -> None:
    (tmp_path / "cgi-bin").mkdir()
    (tmp_path / "cgi-bin" / "ping.cgi").write_text(
        "use CGI;\nmy $q = CGI->new;\nmy $host = $q->param('host');\n"
        'system("ping -c 1 $host");\n',
        encoding="utf-8",
    )
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    (finding,) = out.findings
    assert finding.check_id == "code.pattern.shell" and finding.severity == Severity.critical
    assert finding.evidence["rules"] == ["own-pl-shell"]
    assert finding.evidence["flows"][0]["steps"][0]["names"] == ["host"]


def test_perl_strings_pod_regexes_and_data_are_not_code() -> None:
    quiet = [
        "my $s = 'system(\"ls $x\")';",
        "my $t = q{eval $code};",
        "my $u = qw(system exec eval);",
        '=pod\n\nsystem("rm $dir");\n\n=cut',
        "print <<'EOF';\neval $code;\nEOF",
        "$x =~ s/#.*//; # eval $code",
        "$x =~ m{eval $code}x;",
        "my $n = $#items; my %h = (s => 1, y => 2);",
        '__END__\nsystem("rm -rf $dir");',
    ]
    for text in quiet:
        assert _rules("lib/Shop.pm", f"use strict;\n{text}\n1;\n") == [], text
    # The line after a regex with a # in it is still read.
    after = "$x =~ s/#//g;\neval $code;\n"
    assert _rules("lib/Shop.pm", after) == [("own-pl-eval", 2)]


@pytest.mark.parametrize(
    "rel", ["t/order.t", "t/lib/Helper.pm", "xt/author.t", "local/lib/perl5/X.pm"]
)
def test_perl_tests_and_installed_modules_are_left_alone(rel: str) -> None:
    text = 'system("ls $dir");\neval $code;\n'
    assert own.check_text(rel, text) == []
    assert len(own.check_text("lib/Shop.pm", text)) == 2


# --- C and C++ --------------------------------------------------------------------------------


def test_c_and_cpp_go_to_opengrep_and_the_line_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = ["src/main.c", "src/server.cpp", "include/shop.h", "src/util.cc", "fw/sketch.ino"]
    for rel in names:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("int x;\n", encoding="utf-8")
    got = tools.collect(tmp_path, [], [])
    assert sorted(got.files["c"]) == sorted(names) and got.uncovered == {}
    handed: list[str] = []

    def fake(root: Path, todo: list[str], work: Path) -> tools.RunOut:
        handed.extend(todo)
        return tools.RunOut()

    monkeypatch.setattr(cp, "run_opengrep", fake)
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert sorted(handed) == sorted(names)
    assert out.scanners["sfrules"] == "ran on 5 files: 0 found"
    assert cp.NOT_CHECKED not in out.scanners and out.stats["files"]["c"] == 5


@pytest.mark.parametrize(
    "rel",
    [
        "third_party/zlib/inflate.c",
        "deps/libuv/src/unix/core.c",
        "external/json/json.hpp",
        "src/httplib.h",
        "lib/sqlite3.c",
        "src/stb_image.h",
        "vendor/mongoose/mongoose.c",
    ],
)
def test_a_c_library_copied_into_the_repo_is_left_out(tmp_path: Path, rel: str) -> None:
    (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / rel).write_text("char b[8]; void f(char *s) { gets(b); }\n", encoding="utf-8")
    got = tools.collect(tmp_path, [], [])
    assert got.files["c"] == [] and got.vendored == {rel}
    assert files.vendored_c(rel) and not files.vendored_c("src/http.c")


def test_c_strings_comments_and_tests_are_not_code() -> None:
    quiet = [
        "/* gets(name); */",
        "// system(cmd); printf(msg);",
        'const char *help = "never gets(buf); curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0)";',
        "#if 0\n#endif",
    ]
    for text in quiet:
        assert _rules("src/main.c", f"{text}\nint main(void) {{ return 0; }}\n") == [], text
    code = "char b[8];\nvoid f(void) { gets(b); tmpnam(b); }\n"
    assert _rules("src/main.c", code) == [("own-c-gets", 2), ("own-c-tmpfile", 2)]
    for rel in ("tests/test_io.c", "test/main.cpp", "examples/demo.c", "fuzz/parse.c"):
        assert own.check_text(rel, code) == [], rel


def test_c_text_from_outside_is_followed_into_another_file(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/run.c").write_text(
        "#include <stdlib.h>\n"
        "void run_job(char *cmd)\n{\n    system(cmd);\n}\n"
        "static void quiet(char *cmd)\n{\n    system(cmd);\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "src/net.c").write_text(
        "#include <sys/socket.h>\nvoid run_job(char *cmd);\nvoid quiet(char *cmd);\n"
        'void on_job(int s)\n{\n    char cmd[64] = "jobctl ";\n'
        "    recv(s, cmd + 7, 50, 0);\n    run_job(cmd);\n    quiet(cmd);\n}\n"
        'void on_tick(void)\n{\n    char cmd[64] = "jobctl tick";\n    run_job(cmd);\n}\n',
        encoding="utf-8",
    )
    res = tools.run_own(tmp_path, ["src/net.c", "src/run.c"])
    hits = [(h.rule, h.file, h.line) for h in res.hits]
    # the static quiet() of run.c is not the one net.c declares: only run_job is followed
    assert hits == [("own-c-shell", "src/run.c", 4)]
    flow = res.hits[0].flow
    assert flow is not None and flow.steps[0][1:] == ("src/net.c", 8)
    assert flow.steps[-1][1:] == ("src/run.c", 4)


def test_a_long_built_variable_name_in_eval_is_read_quickly() -> None:
    import time

    name = "_".join(["fluxion", "done"] * 20)
    script = "f() {\n  eval ${" + name + '}_${UNDO["$c"]}_$id\n}\n'  # minutes before the fix
    start = time.monotonic()
    own.check_text("bin/tool.sh", script)
    assert time.monotonic() - start < 2


def test_cpp_text_from_outside_is_followed_into_a_method_of_another_file(tmp_path: Path) -> None:
    (tmp_path / "jobs.cpp").write_text(
        '#include <cstdlib>\n#include "jobs.h"\n'
        "void ReportJob::action(char *cmd) const\n{\n    system(cmd);\n}\n"
        "void QuietJob::action(char *cmd) const\n{\n    system(cmd);\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "net.cpp").write_text(
        '#include <sys/socket.h>\n#include "jobs.h"\n'
        'void onJob(int s)\n{\n    char cmd[64] = "report ";\n    recv(s, cmd + 7, 50, 0);\n'
        "    const Job& job = ReportJob();\n    job.action(cmd);\n}\n"
        'void onTick()\n{\n    char cmd[64] = "tick";\n    Job *job = new QuietJob;\n'
        "    job->action(cmd);\n}\n",
        encoding="utf-8",
    )
    res = tools.run_own(tmp_path, ["jobs.cpp", "net.cpp"])
    assert [(h.rule, h.file, h.line) for h in res.hits] == [("own-c-shell", "jobs.cpp", 5)]
