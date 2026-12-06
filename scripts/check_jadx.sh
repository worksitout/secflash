#!/usr/bin/env bash
# Checks inside the worker container that jadx turns a real Android build back into source under
# the worker's own arguments and limits: prints the Java and jadx versions, takes the path of an
# APK (inside the container), hands its classes*.dex to worker.jobs.build.decompile.run exactly
# as the build check does, and prints how many source files came out, how many classes of the
# app were read, peak memory, seconds, and PASS or FAIL. Nothing from the APK is run, and the
# temp folder is deleted. Uses: java, the jadx jar, python, worker.jobs.build.decompile from the
# tree in SECFLASH_APP_DIR (default /app). Used by: the owner after a deploy:
#   docker compose cp shop.apk worker:/tmp/shop.apk
#   docker compose exec -T worker bash -s -- /tmp/shop.apk < scripts/check_jadx.sh
set -uo pipefail

APP_DIR="${SECFLASH_APP_DIR:-/app}"
JAR="${SECFLASH_JADX_JAR:-/opt/jadx/jadx.jar}"
apk="${1:-}"
[ -n "$apk" ] || { echo "usage: check_jadx.sh /path/to/app.apk"; exit 1; }
[ -f "$apk" ] || { echo "FAIL: no such file: $apk"; exit 1; }
command -v java >/dev/null || { echo "FAIL: java is not on PATH"; exit 1; }
[ -f "$JAR" ] || { echo "FAIL: the jadx jar is not at $JAR"; exit 1; }
echo "java -version: $(java -version 2>&1 </dev/null | head -n 1)"
echo "jadx --version: $(java -Xmx256m -cp "$JAR" jadx.cli.JadxCLI --version 2>&1 </dev/null | tail -n 1)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$APP_DIR" || { echo "FAIL: no such folder: $APP_DIR"; exit 1; }

python - "$apk" "$work" <<'PY'
import re
import sys
import zipfile
from pathlib import Path

from worker.jobs.build import decompile
from worker.jobs.build.readable import Readable

apk, work = Path(sys.argv[1]), Path(sys.argv[2])
print(f"arguments and limits from: {decompile.__file__}")
build, tree = work / "build", Readable(root=work / "readable")
build.mkdir()
tree.root.mkdir()
# Only the dex files at the top of the archive, as the build check's unpacker leaves them.
with zipfile.ZipFile(apk) as z:
    for info in z.infolist():
        if re.fullmatch(r"classes\d*\.dex", info.filename) and info.file_size <= 100 * 1024 * 1024:
            (build / info.filename).write_bytes(z.read(info))
dex = decompile.dex_files(build)
print(f"dex files: {len(dex)} ({sum(p.stat().st_size for p in dex) // (1024 * 1024)} MB)")
found = decompile.tool()
if found is None:
    print("FAIL: the worker does not find Java or the jadx jar")
    sys.exit(1)
print("command: " + " ".join(decompile.command(*found, work / "jadx", dex[: decompile.MAX_DEX])))
print(
    f"limits: heap {decompile.HEAP_MB} MB, whole process {decompile.MEMORY_MB} MB, "
    f"{decompile.TIMEOUT} s, {decompile.MAX_OUT_FILES:,} files or "
    f"{decompile.MAX_OUT_BYTES // (1024 * 1024)} MB written"
)
got = decompile.run(build, work / "jadx", tree)
sources = work / "jadx" / "out" / "sources"
written = sum(1 for _ in sources.rglob("*.java")) if sources.is_dir() else 0
print(f"exit code: {got.code}   stopped: {got.stopped or 'no'}")
print(f"source files written: {written:,}")
print(f"classes of the app read: {len(got.files):,}")
print(f"library classes skipped: {got.library:,}")
print(f"classes jadx left a failure note in: {len(got.failed):,}   its own error count: {got.errors:,}")
print(f"left out for a cap: {got.left_out:,}")
print(f"peak memory: {got.peak_mb} MB   seconds: {got.seconds}")
kinds: dict[str, int] = {}
for f in got.name_places(got.findings):
    kinds[f.check_id] = kinds.get(f.check_id, 0) + 1
print("findings by kind: " + (", ".join(f"{k} x{n}" for k, n in sorted(kinds.items())) or "none"))
example = next(iter(got.name_places(got.findings)), None)
if example is not None:
    print(f"one place as a person sees it: {example.location} methods {example.evidence['methods']}")
print(f"status line: {got.status}")
ok = got.ran and not got.stopped and got.code in (0, 3) and bool(got.files)
print("PASS" if ok else "FAIL: see the exit code, the stop reason and the counts above")
sys.exit(0 if ok else 1)
PY
