#!/usr/bin/env bash
# Checks inside the worker container that the pinned Opengrep follows request data from one file
# into another with our rules: prints its version, scans a two-file Python sample it writes to a
# temp folder (a Flask view hands a form value to a helper that runs it in a shell) and says
# whether sf-py-shell came out. Uses: opengrep, python, worker.jobs.code_patterns.opengrep_run. Used by:
# the owner after a deploy: docker compose exec -T worker bash -s < scripts/check_opengrep.sh
set -uo pipefail

APP_DIR="${SECFLASH_APP_DIR:-/app}"
command -v opengrep >/dev/null || { echo "FAIL: opengrep is not on PATH"; exit 1; }
echo "opengrep --version: $(opengrep --version </dev/null 2>&1 | head -n 1)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/repo/app" "$work/home"
echo "arguments from: $(cd "$APP_DIR" && python -c "from worker.jobs.code_patterns import opengrep_run; print(opengrep_run.__file__)" </dev/null | tr -d '\r')"
: > "$work/repo/app/__init__.py"
cat > "$work/repo/app/views.py" <<'PY'
from flask import Flask, request

from app.shell import run_tool

app = Flask(__name__)


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form["host"]
    return str(run_tool(host))
PY
cat > "$work/repo/app/shell.py" <<'PY'
import os


def run_tool(host):
    return os.system("ping -c 1 " + host)
PY

# The worker's own arguments, one per line: the rule folder, the caps, and with "on" the
# cross-file flag and --project-root . (each run below starts in the sample's top folder, as
# the worker starts in the clone). They come from the tree in SECFLASH_APP_DIR (default /app).
args_of() {
  (cd "$APP_DIR" && python -c "
import sys
from worker.jobs.code_patterns import opengrep_run
print('\n'.join(opengrep_run.opengrep_args(cross_file=sys.argv[1] == 'on')))" "$1" </dev/null)
}

# Prints what one run found: rule, file and line, the files on the data's path, error kinds.
report() {
  python - "$1" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except ValueError:
    print("    output is not JSON"); sys.exit(0)
def places(steps, out):
    for s in steps:
        out.append(f"{s['kind']} {s['location']['path']}:{s['location']['start']['line']}")
        places(s.get("children") or [], out)
    return out
for r in data.get("results") or []:
    print(f"    found {r['check_id']} at {r['path']}:{r['start']['line']}")
    trace = (r.get("extra") or {}).get("dataflow_trace")
    if isinstance(trace, list):
        print("    path (list of steps, the Opengrep 2 shape): " + " -> ".join(places(trace, [])))
    elif isinstance(trace, dict):
        print("    path (record, the 1.x shape) with keys: " + ", ".join(sorted(trace)))
    else:
        print("    no dataflow_trace on this result")
for e in data.get("errors") or []:
    print(f"    error kind: {e.get('type')} (rule {e.get('rule_id')}, path {e.get('path')})")
PY
}

# run <label> <on|off> <target>...: 0 when sf-py-shell was found in app/shell.py.
run() {
  local label="$1" cross="$2"; shift 2
  local out="$work/out.json" args
  mapfile -t args < <(args_of "$cross" | tr -d '\r')
  [ "${#args[@]}" -gt 0 ] || { echo "FAIL: could not read the worker's arguments from $APP_DIR"; exit 1; }
  echo "--- $label"
  echo "    opengrep ${args[*]} $*"
  (cd "$work/repo" && HOME="$work/home" LC_ALL=C.UTF-8 opengrep "${args[@]}" "$@" </dev/null >"$out" 2>"$work/err.txt")
  local code=$?
  echo "    exit code $code"
  [ "$code" -eq 0 ] || sed 's/^/    stderr: /' "$work/err.txt" | head -n 15
  report "$out"
  grep -q '"check_id": *"sf-py-shell"' "$out" && grep -q 'app/shell.py' "$out"
}

run "one file at a time, target app/shell.py (must find nothing: the request is in the other file)" off app/shell.py
plain=$?
run "across files, target app/shell.py (what the worker hands over)" on app/shell.py
cross=$?
run "across files, both files as targets" on app/views.py app/shell.py
both=$?

echo "---"
[ "$plain" -ne 0 ] || echo "NOTE: found without the cross-file flag, so this sample does not prove cross-file following"
if [ "$cross" -eq 0 ]; then
  echo "PASS: request data was followed from app/views.py into app/shell.py"
elif [ "$both" -eq 0 ]; then
  echo "PARTLY: found only when both files are targets; the worker hands over the file with the dangerous call alone, so worth_reading in prefilter.py must hand over the request's file too"
  exit 2
else
  echo "FAIL: sf-py-shell did not come out across files"
  exit 1
fi
