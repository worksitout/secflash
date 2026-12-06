"""Turns an Android build's compiled Java code (classes*.dex, already unpacked) back into Java
source with jadx (Apache-2.0, a separate program on a Java runtime), so the Android source rules,
the key scan and the text readers see the app's code and not only its strings. jadx runs under
the capped-process helper of the pattern scanners: a heap limit, a memory cap on the whole
process, a time limit, one thread, and a cap on what it may write. Nothing from the build is
run: jadx reads the dex files as data, into a fresh folder the build check deletes. The app's own
classes go into the readable tree; library code (androidx, kotlin, com.google, okhttp3...) is
left out. Places are named by class and method, never by a path or a line of made source.
Without Java or jadx the step is skipped and says so.
Uses: worker.jobs.code_patterns.opengrep_run (_run_capped), worker.jobs.code_mobile
(android_code, android_source), worker.jobs.code_patterns.own_follow.Source,
worker.jobs.build.readable.
Used by: worker.jobs.build.run, scripts/check_jadx.sh, tests/test_build_decompile.py.
"""

import os
import re
import shutil
import subprocess  # noqa: S404 (only its exception type; the run is opengrep_run._run_capped)
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.findings import FindingIn
from worker.jobs import code_mobile
from worker.jobs.build import readable
from worker.jobs.build.readable import Readable
from worker.jobs.code_mobile import android_code
from worker.jobs.code_patterns import opengrep_run
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_rules.model import Place

MB = 1024 * 1024
JAR = "/opt/jadx/jadx.jar"  # the worker image's copy; SECFLASH_JADX_JAR names another
MAIN = "jadx.cli.JadxCLI"
# The worker's container has 1536 MB and the worker itself is in it. A Java program uses its
# heap plus about 150 to 250 MB of its own, so the heap is 768 MB and the whole process is
# stopped at 1100 MB, which leaves the worker what it has during an Opengrep run (1024 MB cap).
HEAP_MB = 768
MEMORY_MB = 1100
TIMEOUT = 600  # seconds; a job is reaped after 30 minutes
MAX_DEX = 30  # dex files handed over; a build has one per 65,536 methods
# What one run may write (source, its log and its temp files together); looked at every
# WATCH_EVERY seconds while it runs.
MAX_OUT_FILES = 60_000
MAX_OUT_BYTES = 600 * MB
WATCH_EVERY = 2.0
# What is handed on to the rules: the app's own classes, each up to this size.
MAX_SOURCES = 3000
MAX_SOURCE_BYTES = 512_000
PREFIX = "decompiled/"  # where the source sits in the readable tree
ORIGIN = "class "  # how a file of it is named in a finding: "class com.shop.Login"
NAME = "source from the build"  # in the scan's scanners list
SKIPPED = "skipped: Java or jadx is not installed, so the build's code was read as strings only"
_DEX = re.compile(r"^classes\d*\.dex$")
_COUNT = re.compile(rb"finished with errors, count: (\d+)")
_FAILED = "JADX ERROR"  # the comment jadx leaves where it could not make source
# Code the app's maker didn't write. A class under the app's own package is never one of these.
LIBRARIES = (
    "android.", "androidx.", "com.android.", "com.google.", "dalvik.", "java.", "javax.", "j$.",
    "kotlin.", "kotlinx.", "org.jetbrains.", "org.intellij.", "okhttp3.", "okio.", "retrofit2.",
    "com.squareup.", "io.reactivex.", "rx.", "org.reactivestreams.", "dagger.", "com.facebook.",
    "org.apache.", "io.flutter.", "com.fasterxml.", "org.json.", "io.grpc.", "io.perfmark.",
    "com.bumptech.", "org.chromium.", "com.airbnb.", "io.sentry.", "com.revenuecat.",
    "com.stripe.", "com.amazonaws.", "com.microsoft.", "io.realm.", "org.bouncycastle.",
    "org.slf4j.", "com.onesignal.", "io.ktor.", "coil.", "org.koin.", "com.jakewharton.",
    "timber.", "bolts.", "com.appsflyer.", "com.adjust.", "io.branch.", "com.swmansion.",
    "com.reactnativecommunity.", "expo.", "org.conscrypt.", "org.xmlpull.", "org.kxml2.",
    "net.sqlcipher.", "com.getcapacitor.", "io.invertase.", "com.unity3d.", "com.applovin.",
    "com.ironsource.", "com.bytedance.", "com.segment.", "com.amplitude.", "com.mixpanel.",
    "io.intercom.", "com.braintreepayments.", "com.paypal.", "com.adyen.", "io.jsonwebtoken.",
    "org.greenrobot.", "com.tencent.", "org.checkerframework.", "com.nimbusds.", "net.openid.",
    "org.webrtc.", "com.datadog.", "com.launchdarkly.", "io.opentelemetry.", "org.junit.",
    "junit.", "org.hamcrest.", "org.mockito.", "io.jsonwebtoken.", "com.caverock.",
)  # fmt: skip
_BLOCK_WORDS = frozenset(
    ["if", "for", "while", "switch", "catch", "synchronized", "try", "do", "else", "return"]
)
_METHOD = re.compile(r"([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws\s+[\w.$,\s]+)?\{\s*$")
_NOT_A_DECLARATION = re.compile(r"\b(?:new|return|throw|else)\b|[=(]|\.\s*$")


@dataclass
class Decompiled:
    status: str = ""  # one line for the scan's scanners list
    ran: bool = False  # jadx was started
    code: int | None = None  # its exit code; None when it was stopped or never ran
    stopped: str = ""  # "memory cap", "time cap" or "size cap"
    # readable-tree path -> class name, for the app's own classes handed to the rules
    files: dict[str, str] = field(default_factory=dict)
    failed: set[str] = field(default_factory=set)  # own classes jadx left a failure note in
    library: int = 0  # classes left out as library code
    left_out: int = 0  # own classes over a cap
    errors: int = 0  # jadx's own count of what it could not make source of
    dex: int = 0
    peak_mb: int = 0
    seconds: float = 0.0
    findings: list[FindingIn] = field(default_factory=list)
    root: Path | None = None  # the readable tree, while it exists

    @property
    def whole(self) -> bool:
        """Every class of the build came out and was handed on."""
        return self.ran and self.code == 0 and not self.stopped and not self.left_out

    def keep_open(self, evidence: dict[str, Any] | None) -> bool:
        """Whether an open issue in decompiled source that this run didn't report stays open:
        yes when the step didn't run or was cut short, when jadx could not read the issue's
        class this time, or when the class didn't come out of a run that had failures or left
        classes out. A class that was read whole and no longer has the issue closes it."""
        ev = evidence or {}
        file = str(ev.get("file") or "")
        if ev.get("decompiled"):
            name = str(ev.get("class") or "")
        elif file.startswith(ORIGIN):
            name = file.removeprefix(ORIGIN)  # a key the key scan found in that class
        else:
            return False
        if not self.ran or self.stopped or self.code not in (0, 3):
            return True
        if name in self.failed:
            return True
        if name in self.files.values():
            return False
        return self.code != 0 or bool(self.left_out)

    def record(self) -> dict[str, Any]:
        """For the scan record: counts only, never a name from the build."""
        return {
            "tool": "jadx",
            "ran": self.ran,
            "classes_read": len(self.files),
            "classes_not_read": len(self.failed),
            "library_classes_skipped": self.library,
            "left_out": self.left_out,
            "errors": self.errors,
            "stopped": self.stopped,
            "peak_mb": self.peak_mb,
            "seconds": self.seconds,
        }

    def name_places(self, findings: list[FindingIn]) -> list[FindingIn]:
        """Findings in decompiled source, named by class and method: the path in the readable
        tree and line numbers of made source mean nothing to the app's owner."""
        return [self._named(f) for f in findings]

    def _named(self, f: FindingIn) -> FindingIn:
        ev = f.evidence or {}
        file = str(ev.get("file") or "")
        name = self.files.get(file)
        if name is None:
            return f
        lines = [n for n in (ev.get("lines") or [ev.get("line")]) if isinstance(n, int)]
        methods = methods_of(self.root / file, lines) if self.root and lines else []
        kept = {k: v for k, v in ev.items() if k not in ("line", "lines", "link")}
        evidence = {**kept, "file": name, "class": name, "methods": methods, "decompiled": True}
        return f.model_copy(
            update={
                "title": f.title.replace(file, name),
                "location": f.location.replace(file, name),
                "summary": f.summary.replace(file, name),
                "evidence": evidence,
            }
        )


def tool() -> tuple[str, str] | None:
    """(java, the jadx jar), or None when either is missing."""
    java = shutil.which("java")
    jar = os.environ.get("SECFLASH_JADX_JAR") or JAR
    return (java, jar) if java and Path(jar).is_file() else None


def java_args(work: Path) -> list[str]:
    """One small serial collector and one processor: jadx's launcher asks for 70% of the
    machine's memory and three collector threads. Its temp files and home are in the run's
    folder. The proxy settings point every network connection Java could open at a closed local
    port: jadx opens none while it decompiles, and so none can leave."""
    return [
        f"-Xmx{HEAP_MB}m", "-Xms64m", "-XX:+UseSerialGC", "-XX:ReservedCodeCacheSize=64m",
        "-XX:ActiveProcessorCount=1", "-XX:-UsePerfData", "-Djava.awt.headless=true",
        f"-Djava.io.tmpdir={work / 'tmp'}", f"-Duser.home={work / 'home'}",
        "-DsocksProxyHost=127.0.0.1", "-DsocksProxyPort=9",
    ]  # fmt: skip


def jadx_args(out: Path) -> list[str]:
    """Source only (--no-res: the manifest and resources are read by our own code already),
    one thread, no config file, names as they are in the build: no deobfuscation, no renaming
    for a file system that ignores case, no class names taken from debug data. Only failures
    are logged and noted in the source."""
    return [
        "--config", "none", "--output-dir", str(out), "--no-res", "--threads-count", "1",
        "--log-level", "error", "--comments-level", "error", "--fs-case-sensitive",
        "--use-source-name-as-class-name-alias", "never",
    ]  # fmt: skip


def command(java: str, jar: str, work: Path, inputs: list[Path]) -> list[str]:
    return [
        java, *java_args(work), "-cp", jar, MAIN, *jadx_args(work / "out"),
        *[str(p) for p in inputs],
    ]  # fmt: skip


def _env(work: Path) -> dict[str, str]:
    """A short list, not the worker's environment: none of its keys, no JAVA_TOOL_OPTIONS and
    no JADX_* switch (they can turn jadx's own safety checks off) reaches the run."""
    kept = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    return {
        **kept,
        "HOME": str(work / "home"),
        "LC_ALL": "C.UTF-8",
        "JADX_CONFIG_DIR": str(work / "home" / "config"),
        "JADX_CACHE_DIR": str(work / "home" / "cache"),
        "JADX_TMP_DIR": str(work / "tmp"),
    }


class _Watch:
    """Says stop once the run's folder holds more files or bytes than a run may write."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.next = time.monotonic() + WATCH_EVERY

    def __call__(self) -> bool:
        if time.monotonic() < self.next:
            return False
        self.next = time.monotonic() + WATCH_EVERY
        count = size = 0
        for top, _dirs, names in os.walk(self.folder, followlinks=False):
            for name in names:
                count += 1
                try:
                    size += os.lstat(os.path.join(top, name)).st_size
                except OSError:
                    continue
            if count > MAX_OUT_FILES or size > MAX_OUT_BYTES:
                return True
        return False


def dex_files(build: Path) -> list[Path]:
    """The build's own dex files, at its top: real files only, never a link."""
    return [
        p
        for p in sorted(build.iterdir())
        if _DEX.match(p.name) and p.is_file() and not p.is_symlink()
    ]


def is_library(name: str, own: str) -> bool:
    if name.rsplit(".", 1)[-1] == "R":
        return True  # the generated table of resource numbers
    if own and (name == own or name.startswith(own + ".")):
        return False
    return name.startswith(LIBRARIES)


def methods_of(path: Path, lines: list[int]) -> list[str]:
    """The methods the lines of a decompiled file are in, in the file's order."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    bare = Source(path.name, "java", text).bare.split("\n")
    found = [method_at(bare, n) for n in sorted(set(lines))]
    return list(dict.fromkeys(m for m in found if m))


def method_at(bare: list[str], line: int) -> str:
    """The name of the method a line is in ("" in a field or a static block). bare: the
    file's lines with strings and comments blanked. Walks up to each block that holds the line
    and takes the first that is a method's declaration."""
    depth = 0
    for i in range(min(line, len(bare)) - 2, -1, -1):
        text = bare[i]
        for at in range(len(text) - 1, -1, -1):
            if text[at] == "}":
                depth += 1
            elif text[at] == "{":
                if depth:
                    depth -= 1
                    continue
                m = _METHOD.search(text[: at + 1])
                if (
                    m
                    and m.group(1) not in _BLOCK_WORDS
                    and not _NOT_A_DECLARATION.search(text[: m.start(1)])
                ):
                    return m.group(1)
    return ""


def run(build: Path, work: Path, tree: Readable, package: str = "", ref: str = "") -> Decompiled:
    """Decompile the unpacked build's dex files into work (made here, deleted by the caller
    with the rest of the job's folder), put the app's own classes into the readable tree and
    run the Android source rules on them. Never raises for anything jadx does."""
    out = Decompiled(root=tree.root)
    dex = dex_files(build)
    out.dex = len(dex)
    if not dex:
        out.status = "ran: the build holds no compiled Java code"
        out.ran, out.code = True, 0
        return out
    found = tool()
    if found is None:
        out.status = SKIPPED
        return out
    for folder in ("out", "tmp", "home"):
        (work / folder).mkdir(parents=True, exist_ok=True)
    out.ran = True
    out.left_out = max(0, len(dex) - MAX_DEX)
    begin = time.monotonic()
    log = work / "jadx.log"
    try:
        # The pattern scanners' capped runner: the same memory watch and kill as Opengrep's.
        out.code, out.peak_mb = opengrep_run._run_capped(
            command(*found, work, dex[:MAX_DEX]), work, _env(work), log, TIMEOUT,
            memory_mb=MEMORY_MB, stop=_Watch(work),
        )  # fmt: skip
    except opengrep_run._OverMemory:
        out.stopped, out.peak_mb = "memory cap", MEMORY_MB
    except opengrep_run._Stopped:
        out.stopped = "size cap"
    except subprocess.TimeoutExpired:
        out.stopped = "time cap"
    except OSError as exc:
        out.ran = False
        out.status = f"skipped: Java could not be started ({type(exc).__name__})"
        return out
    out.seconds = round(time.monotonic() - begin, 1)
    out.errors = _error_count(log)
    places = _collect(work / "out" / "sources", tree, package, out)
    out.findings = code_mobile.android_source(places, "build", ref)
    out.status = _status(out)
    return out


def _error_count(log: Path) -> int:
    """jadx's own count from the end of its log. Only the number is read: the log can quote
    the build's code, and it is deleted with the run's folder."""
    try:
        with log.open("rb") as f:
            f.seek(max(0, log.stat().st_size - 64 * 1024))
            counts = _COUNT.findall(f.read())
    except OSError:
        return 0
    return int(counts[-1]) if counts else 0


def _collect(sources: Path, tree: Readable, package: str, out: Decompiled) -> list[Place]:
    """Hand the app's own classes to the readable tree, the package of the app first, and
    return what the Android source rules found in them (with the method in each place)."""
    own: list[tuple[bool, str, Path]] = []
    for top, dirs, names in os.walk(sources, followlinks=False):
        dirs.sort()
        for file in sorted(names):
            path = Path(top) / file
            if not file.endswith(".java") or path.is_symlink() or not path.is_file():
                continue
            name = path.relative_to(sources).with_suffix("").as_posix().replace("/", ".")
            if is_library(name, package):
                out.library += 1
                continue
            mine = bool(package) and name.startswith(package + ".")
            own.append((not mine, name, path))
    places: list[Place] = []
    for _, name, path in sorted(own):
        rel = PREFIX + name.replace(".", "/") + ".java"
        over = len(out.files) >= MAX_SOURCES or path.stat().st_size > MAX_SOURCE_BYTES
        before = len(tree.files)
        if not over:
            readable.add_text(tree, path, ORIGIN + name, as_name=rel)
        if over or len(tree.files) == before:
            out.left_out += 1
            continue
        out.files[rel] = name
        text = path.read_text(encoding="utf-8", errors="replace")
        if _FAILED in text:
            out.failed.add(name)
        found = android_code.check_text(rel, text)
        if found:
            bare = Source(rel, "java", text).bare.split("\n")
            for p in found:
                method = method_at(bare, p.line)
                what = f"{p.what} (in {method}())" if method else p.what
                places.append(Place(p.kind, p.file, p.line, what, p.severity))
    return places


def _status(out: Decompiled) -> str:
    parts = [f"{len(out.files):,} classes of the app read"]
    if out.library:
        parts.append(f"{out.library:,} library classes skipped")
    if out.failed:
        parts.append(f"{len(out.failed):,} classes could not be read")
    if out.left_out:
        parts.append(f"{out.left_out:,} left out (too many or too large)")
    if out.stopped:
        parts.append(f"stopped at the {out.stopped}, what came out was kept")
    elif out.code not in (0, 3):
        parts.append(f"jadx ended early (exit {out.code}), what came out was kept")
    return f"ran: {', '.join(parts)}, {len(out.findings)} found"
