"""Tests for turning an Android build's compiled code back into source
(worker.jobs.build.decompile). jadx and Java are never needed: the capped runner is replaced by
a fake that writes a small source tree (the way the Opengrep tests replace it), and a stand-in
program (tests/fixtures/fake_jadx.py) goes through the real capped runner for the caps. Checked:
the arguments and limits, that the app's own classes reach the readable tree and the Android
source rules while library code is left out, that places are named by class and method and
never by a path, the failure paths (no Java or jadx, time cap, memory cap, size cap, partial
output, an early exit), which open issues stay open, and that a key keeps the build's own file
as its place. No database.

Uses: worker.jobs.build (decompile, keys, readable), worker.jobs.code_patterns.opengrep_run,
tests/fixtures/fake_jadx.py. Used by: pytest.
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from core.findings import FindingIn
from worker.jobs.build import decompile, keys
from worker.jobs.build.readable import Readable
from worker.jobs.code_patterns import opengrep_run

FAKE = Path(__file__).parent / "fixtures" / "fake_jadx.py"
LOGIN = """package com.shop.app;

import android.util.Log;
import javax.crypto.spec.SecretKeySpec;

public class Login {
    private static final String TAG = "Login";

    public void signIn(String user, String password) {
        if (user != null) {
            Log.d(TAG, "signing in " + password);
        } else {
            new Thread(new Runnable() {
                @Override
                public void run() {
                    Log.e(TAG, password);
                }
            }).start();
        }
    }

    private SecretKeySpec key() {
        return new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
    }
}
"""
BROKEN = """package com.shop.app;

public class Sync {
    /* JADX ERROR: Method load error */
    public void push() {
    }
}
"""
LIBRARY = """package androidx.core;

public class Leaky {
    public void call(String password) {
        android.util.Log.d("x", password);
    }
}
"""
OTHER = """package a.b;

public class c {
    public void a(android.content.Context ctx) {
        ctx.openFileOutput("notes", android.content.Context.MODE_WORLD_READABLE);
    }
}
"""
SOURCES = {
    "com/shop/app/Login.java": LOGIN,
    "com/shop/app/Sync.java": BROKEN,
    "com/shop/app/R.java": "package com.shop.app;\npublic final class R {}\n",
    "androidx/core/Leaky.java": LIBRARY,
    "okhttp3/Leaky.java": LIBRARY.replace("androidx.core", "okhttp3"),
    "a/b/c.java": OTHER,
}


def _build(tmp_path: Path, dex: int = 1) -> tuple[Path, Path, Readable]:
    build, work = tmp_path / "build", tmp_path / "jadx"
    build.mkdir()
    for i in range(dex):
        (build / f"classes{i + 1 if i else ''}.dex").write_bytes(b"dex\n035\0")
    tree = Readable(root=tmp_path / "readable")
    tree.root.mkdir()
    return build, work, tree


def _installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decompile, "tool", lambda: ("/usr/bin/java", "/opt/jadx/jadx.jar"))


def _fake_run(
    monkeypatch: pytest.MonkeyPatch,
    result: int | BaseException = 0,
    sources: dict[str, str] | None = None,
    log: str = "",
) -> list[dict[str, Any]]:
    """Replace the capped runner: write the source tree where jadx would, then return the exit
    code or raise what the real runner raises at a cap."""
    _installed(monkeypatch)
    calls: list[dict[str, Any]] = []

    def fake(
        cmd: list[str], cwd: Path, env: dict[str, str], output: Path, limit: float, **caps: Any
    ) -> tuple[int, int]:
        calls.append({"cmd": cmd, "cwd": cwd, "env": env, "limit": limit, **caps})
        out = Path(cmd[cmd.index("--output-dir") + 1]) / "sources"
        for rel, text in (SOURCES if sources is None else sources).items():
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            (out / rel).write_text(text, encoding="utf-8")
        output.write_text(log, encoding="utf-8")
        if isinstance(result, BaseException):
            raise result
        return result, 412

    monkeypatch.setattr(opengrep_run, "_run_capped", fake)
    return calls


def _named(got: decompile.Decompiled) -> dict[str, FindingIn]:
    return {f.check_id.rsplit(".", 1)[-1]: f for f in got.name_places(got.findings)}


def test_own_classes_reach_the_rules_and_are_named_by_class_and_method(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path, dex=2)
    (build / "classes.dex.bak").write_bytes(b"x")
    (build / "assets").mkdir()
    (build / "assets" / "classes9.dex").write_bytes(b"x")  # not at the top: not handed over
    log = "ERROR - finished with errors, count: 3\n"
    calls = _fake_run(monkeypatch, 3, log=log)
    got = decompile.run(build, work, tree, package="com.shop.app", ref="upload-abc")

    cmd = calls[0]["cmd"]
    assert cmd[0] == "/usr/bin/java" and f"-Xmx{decompile.HEAP_MB}m" in cmd
    assert cmd[cmd.index("-cp") + 1 : cmd.index("-cp") + 3] == [
        "/opt/jadx/jadx.jar",
        decompile.MAIN,
    ]
    assert cmd[cmd.index("--threads-count") + 1] == "1" and "--no-res" in cmd
    assert cmd[cmd.index("--config") + 1] == "none" and "--deobf" not in cmd
    assert cmd[-2:] == [str(build / "classes.dex"), str(build / "classes2.dex")]
    assert calls[0]["limit"] == decompile.TIMEOUT and calls[0]["memory_mb"] == decompile.MEMORY_MB
    assert callable(calls[0]["stop"]) and calls[0]["cwd"] == work
    # Its own short environment: nothing of the worker's, and its folders inside the run's.
    env = calls[0]["env"]
    assert set(env) <= {"PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "LC_ALL", "JADX_CONFIG_DIR",
                        "JADX_CACHE_DIR", "JADX_TMP_DIR"}  # fmt: skip
    assert env["HOME"].startswith(str(work)) and env["JADX_TMP_DIR"].startswith(str(work))

    assert got.ran and got.code == 3 and not got.whole and got.peak_mb == 412
    assert sorted(got.files.values()) == ["a.b.c", "com.shop.app.Login", "com.shop.app.Sync"]
    assert got.library == 3  # androidx, okhttp3 and R
    assert got.failed == {"com.shop.app.Sync"} and got.errors == 3
    assert got.status == (
        "ran: 3 classes of the app read, 3 library classes skipped, 1 classes could not be "
        "read, 3 found"
    )
    # In the readable tree for the key scan and the text readers, named by class.
    rel = "decompiled/com/shop/app/Login.java"
    assert tree.files[rel] == ("class com.shop.app.Login", "text")
    assert (tree.root / rel).read_text(encoding="utf-8") == LOGIN
    assert not any("androidx" in name or "okhttp3" in name for name in tree.files)
    # The app's package first, so a cap cuts other code before the app's own.
    assert list(got.files)[0].startswith("decompiled/com/shop/app/")

    found = _named(got)
    assert set(found) == {"log_secrets", "fixed_key", "world_readable"}
    logs = found["log_secrets"]
    assert logs.check_id == "code.mobile.log_secrets"
    assert logs.location == "build/com.shop.app.Login#log_secrets"
    assert "com.shop.app.Login" in logs.title and logs.evidence is not None
    assert logs.evidence["class"] == "com.shop.app.Login" and logs.evidence["decompiled"] is True
    assert logs.evidence["methods"] == ["signIn", "run"]
    assert logs.evidence["found"] == [
        "password is written to the device log (in signIn())",
        "password is written to the device log (in run())",
    ]
    assert found["fixed_key"].evidence["methods"] == ["key"]  # type: ignore[index]
    # An obfuscated name stays what it is in the build.
    assert found["world_readable"].location == "build/a.b.c#world_readable"
    stored = json.dumps([f.model_dump(mode="json") for f in found.values()])
    assert "decompiled/" not in stored and str(tmp_path) not in stored
    assert '"line"' not in stored and '"lines"' not in stored and "github.com" not in stored
    assert "0123456789abcdef" not in stored and "signing in" not in stored
    assert got.record() == {
        "tool": "jadx", "ran": True, "classes_read": 3, "classes_not_read": 1,
        "library_classes_skipped": 3, "left_out": 0, "errors": 3, "stopped": "",
        "peak_mb": 412, "seconds": got.seconds,
    }  # fmt: skip


def test_other_readers_findings_in_decompiled_source_are_named_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    _fake_run(monkeypatch)
    got = decompile.run(build, work, tree)
    rel = "decompiled/com/shop/app/Login.java"
    other = FindingIn(
        check_id="code.rule.something",
        category="code",  # type: ignore[arg-type]
        severity="medium",  # type: ignore[arg-type]
        title=f"Something: {rel}",
        location=f"apk/{rel}#something",
        summary=f"Seen in {rel}.",
        evidence={"file": rel, "line": 23, "link": "https://github.com/apk/blob/x"},
    )
    elsewhere = other.model_copy(update={"evidence": {"file": "assets/app.js", "line": 3}})
    named, same = got.name_places([other, elsewhere])
    assert named.title == "Something: com.shop.app.Login"
    assert named.location == "apk/com.shop.app.Login#something"
    assert named.summary == "Seen in com.shop.app.Login."
    assert named.evidence == {
        "file": "com.shop.app.Login", "class": "com.shop.app.Login", "methods": ["key"],
        "decompiled": True,
    }  # fmt: skip
    assert same is elsewhere


def test_without_java_or_jadx_the_step_is_skipped_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    monkeypatch.setattr(decompile.shutil, "which", lambda name: None)
    got = decompile.run(build, work, tree)
    assert not got.ran and got.status == decompile.SKIPPED and "skipped" in got.status
    assert not got.files and not got.findings and not tree.files and not work.exists()
    assert got.record()["ran"] is False
    # What an earlier run found in the source stays open: nothing was looked at this time.
    assert got.keep_open({"decompiled": True, "class": "com.shop.app.Login"})
    assert got.keep_open({"file": "class com.shop.app.Login"})
    assert not got.keep_open({"file": "classes.dex"}) and not got.keep_open(None)
    # Java alone is not enough: the jar must be there too.
    monkeypatch.setattr(decompile.shutil, "which", lambda name: "/usr/bin/java")
    monkeypatch.setenv("SECFLASH_JADX_JAR", str(tmp_path / "no-such.jar"))
    assert decompile.tool() is None
    (tmp_path / "jadx.jar").write_bytes(b"PK")
    monkeypatch.setenv("SECFLASH_JADX_JAR", str(tmp_path / "jadx.jar"))
    assert decompile.tool() == ("/usr/bin/java", str(tmp_path / "jadx.jar"))


def test_a_build_with_no_dex_file_starts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path, dex=0)
    calls = _fake_run(monkeypatch)
    got = decompile.run(build, work, tree)
    assert not calls and got.whole and got.status == "ran: the build holds no compiled Java code"


@pytest.mark.parametrize(
    ("raised", "why"),
    [
        (subprocess.TimeoutExpired("java", 600), "time cap"),
        (opengrep_run._OverMemory(), "memory cap"),
        (opengrep_run._Stopped(), "size cap"),
    ],
)
def test_a_run_stopped_at_a_cap_keeps_what_came_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raised: BaseException, why: str
) -> None:
    build, work, tree = _build(tmp_path)
    _fake_run(monkeypatch, raised)
    got = decompile.run(build, work, tree, package="com.shop.app")
    assert got.ran and got.code is None and got.stopped == why and not got.whole
    assert "com.shop.app.Login" in got.files.values() and len(got.findings) == 3
    assert f"stopped at the {why}, what came out was kept" in got.status
    assert got.record()["stopped"] == why
    if why == "memory cap":
        assert got.peak_mb == decompile.MEMORY_MB
    # Cut short: an issue it didn't report this time is not taken as fixed.
    assert got.keep_open({"decompiled": True, "class": "com.shop.app.Login"})


def test_an_early_exit_and_a_java_that_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    _fake_run(monkeypatch, 1, sources={})
    got = decompile.run(build, work, tree)
    assert got.ran and got.code == 1 and not got.files
    assert got.status == (
        "ran: 0 classes of the app read, jadx ended early (exit 1), what came out was kept, 0 found"
    )
    assert got.keep_open({"decompiled": True, "class": "com.shop.app.Login"})
    _fake_run(monkeypatch, OSError("exec format error"))
    got = decompile.run(build, tmp_path / "again", tree)
    assert not got.ran and got.status == "skipped: Java could not be started (OSError)"


def test_which_open_issues_stay_open() -> None:
    issue = {"decompiled": True, "class": "com.shop.app.Login"}
    read = {"decompiled/com/shop/app/Login.java": "com.shop.app.Login"}
    # Read whole and not reported again: fixed.
    assert not decompile.Decompiled(ran=True, code=0, files=read).keep_open(issue)
    assert not decompile.Decompiled(ran=True, code=3, files=read).keep_open(issue)
    # jadx could not read that class this time.
    failed = decompile.Decompiled(ran=True, code=3, files=read, failed={"com.shop.app.Login"})
    assert failed.keep_open(issue)
    # The class did not come out: gone from a clean run, unknown after one with failures or
    # one that left classes out.
    assert not decompile.Decompiled(ran=True, code=0).keep_open(issue)
    assert decompile.Decompiled(ran=True, code=3).keep_open(issue)
    assert decompile.Decompiled(ran=True, code=0, left_out=4).keep_open(issue)
    # A key the key scan placed in a class follows the same rule; anything else is not ours.
    assert decompile.Decompiled(ran=True, code=3).keep_open({"file": "class com.shop.app.Login"})
    assert not decompile.Decompiled(ran=True, code=3).keep_open({"file": "assets/app.js"})


def test_caps_on_what_is_handed_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    build, work, tree = _build(tmp_path, dex=3)
    monkeypatch.setattr(decompile, "MAX_SOURCES", 2)
    monkeypatch.setattr(decompile, "MAX_DEX", 2)
    big = "package z;\npublic class Big {}\n" + "// filler\n" * 200
    monkeypatch.setattr(decompile, "MAX_SOURCE_BYTES", len(big) - 1)
    calls = _fake_run(monkeypatch, 0, sources={**SOURCES, "z/Big.java": big})
    got = decompile.run(build, work, tree, package="com.shop.app")
    assert [Path(p).name for p in calls[0]["cmd"][-2:]] == ["classes.dex", "classes2.dex"]
    assert sorted(got.files.values()) == ["com.shop.app.Login", "com.shop.app.Sync"]
    assert got.left_out == 3 and not got.whole  # a dex file, a.b.c and the big class
    assert "3 left out (too many or too large)" in got.status


def test_method_names() -> None:
    lines = LOGIN.split("\n")
    at = {text.strip(): n for n, text in enumerate(lines, start=1)}
    assert decompile.method_at(lines, at['Log.d(TAG, "signing in " + password);']) == "signIn"
    assert decompile.method_at(lines, at["Log.e(TAG, password);"]) == "run"
    assert decompile.method_at(lines, at['private static final String TAG = "Login";']) == ""
    code = [
        "public class A extends B<java.util.List<String>> {",
        "    static {",
        "        System.loadLibrary(x);",
        "    }",
        "    A(int n) throws java.io.IOException {",
        "        super(n);",
        "    }",
        "    protected final <T> java.util.Map<String, T> load(final a.b.C c, int... n) {",
        "        try {",
        "            for (int i : n) {",
        "                view.setOnClickListener(v -> {",
        "                    c.go(i);",
        "                });",
        "            }",
        "        } catch (Exception e) {",
        "            return null;",
        "        }",
        "        return other;",
        "    }",
        "}",
    ]
    assert [decompile.method_at(code, n) for n in (3, 6, 12, 16, 18)] == [
        "", "A", "load", "load", "load",
    ]  # fmt: skip
    assert decompile.method_at(code, 500) == "" and decompile.method_at([], 1) == ""


def test_library_code_and_the_apps_own_package() -> None:
    lib = ["androidx.core.app.A", "kotlin.Unit", "com.google.gson.Gson", "okhttp3.Call",
           "kotlinx.coroutines.Job", "com.shop.app.R"]  # fmt: skip
    assert all(decompile.is_library(name, "com.shop.app") for name in lib)
    own = ["com.shop.app.Login", "a.b.c", "defpackage.Main", "com.googleplex.X", "rxshop.A"]
    assert not any(decompile.is_library(name, "com.shop.app") for name in own)
    # A class under the app's own package is the app's, whatever the package is called.
    assert not decompile.is_library("com.google.myapp.Login", "com.google.myapp")
    assert decompile.is_library("com.google.gson.Gson", "com.google.myapp")


def test_a_key_keeps_the_builds_own_file_as_its_place() -> None:
    hit = {"rule": "stripe-access-token", "masked": "sk_l…XyZ9", "jwt": None}
    for order in (("class com.shop.app.Login", "classes.dex"), ("classes.dex", "class a.b.c")):
        tally = keys._Tally()
        for origin in order:
            tally.add(dict(hit), origin)
        assert [(where, places) for _, where, places in tally.hits()] == [("classes.dex", 2)]
    only = keys._Tally()
    only.add(dict(hit), "class com.shop.app.Login")
    assert only.hits()[0][1] == "class com.shop.app.Login"


def test_the_watch_stops_a_run_that_writes_too_much(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(decompile, "WATCH_EVERY", 0.0)
    for i in range(3):
        (tmp_path / f"f{i}.java").write_bytes(b"x" * 100)
    watch = decompile._Watch(tmp_path)
    assert not watch()
    monkeypatch.setattr(decompile, "MAX_OUT_FILES", 2)
    assert watch()
    monkeypatch.setattr(decompile, "MAX_OUT_FILES", 10)
    monkeypatch.setattr(decompile, "MAX_OUT_BYTES", 250)
    assert watch()
    # Between looks it costs nothing and says nothing.
    monkeypatch.setattr(decompile, "WATCH_EVERY", 60.0)
    assert not decompile._Watch(tmp_path)()


# --- a stand-in program through the real capped runner ---------------------------------------


def _stand_in(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    pytest.importorskip("psutil")
    _installed(monkeypatch)
    monkeypatch.setattr(
        decompile,
        "command",
        lambda java, jar, work, inputs: [sys.executable, str(FAKE), str(work / "out"), mode],
    )


def test_stand_in_with_failures_is_read_and_its_count_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    _stand_in(monkeypatch, "errors")
    got = decompile.run(build, work, tree, package="com.shop.app")
    assert got.code == 3 and got.errors == 4 and not got.stopped and got.peak_mb >= 0
    assert got.files == {"decompiled/com/shop/app/Login.java": "com.shop.app.Login"}
    assert got.library == 1
    found = _named(got)["log_secrets"]
    assert found.evidence is not None and found.evidence["methods"] == ["signIn"]
    assert (work / "jadx.log").is_file()  # inside the run's folder, deleted with it


def test_stand_in_that_hangs_is_stopped_at_the_time_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    _stand_in(monkeypatch, "hang")
    monkeypatch.setattr(decompile, "TIMEOUT", 3)
    got = decompile.run(build, work, tree)
    assert got.stopped == "time cap" and got.code is None and got.seconds < 30
    assert list(got.files.values()) == ["com.shop.app.Login"] and len(got.findings) == 1


def test_stand_in_over_the_memory_cap_is_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    _stand_in(monkeypatch, "hang")
    monkeypatch.setattr(decompile, "MEMORY_MB", 1)  # any running program is over 1 MB
    got = decompile.run(build, work, tree)
    assert got.stopped == "memory cap" and got.seconds < 30


def test_stand_in_that_floods_the_disk_is_stopped_at_the_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build, work, tree = _build(tmp_path)
    _stand_in(monkeypatch, "flood")
    monkeypatch.setattr(decompile, "WATCH_EVERY", 0.2)
    monkeypatch.setattr(decompile, "MAX_OUT_FILES", 40)
    monkeypatch.setattr(decompile, "MAX_SOURCES", 5)
    got = decompile.run(build, work, tree)
    assert got.stopped == "size cap" and got.seconds < 30
    assert len(got.files) == 5 and got.left_out > 0  # what came out, up to the hand-on cap
    written = sum(1 for _ in (work / "out").rglob("*.java"))
    assert written < 5000  # stopped long before the 100,000 it wanted to write


def test_stand_in_that_reads_no_class(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    build, work, tree = _build(tmp_path)
    _stand_in(monkeypatch, "nothing")
    got = decompile.run(build, work, tree)
    assert got.code == 2 and "jadx ended early (exit 2)" in got.status
