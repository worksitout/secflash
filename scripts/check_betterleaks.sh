#!/usr/bin/env bash
# Checks inside the worker container that the pinned Betterleaks finds keys with the worker's own
# arguments: prints its version, makes a git repo in a temp folder with one made-up key in a file
# and one that is only in the history, runs the worker's commands on it (whole history, the files
# as they are, one range of commits) and prints PASS or FAIL per case. Key checks stay off: no
# key is sent anywhere, and the script fails if the arguments would. The two keys are made up
# and put together here at run time (the shape of a GitHub token, as in tests/), so no
# key-shaped text sits in this repo. Uses: betterleaks, git, python, worker.jobs.secret_tool
# from the tree in SECFLASH_APP_DIR (default /app). Used by: the owner after a deploy:
#   docker compose exec -T -e SECFLASH_APP_DIR=/tmp/branch worker bash -s < scripts/check_betterleaks.sh
set -uo pipefail

APP_DIR="${SECFLASH_APP_DIR:-/app}"
export SECFLASH_SECRET_SCANNER=betterleaks
command -v betterleaks >/dev/null || { echo "FAIL: betterleaks is not on PATH"; exit 1; }
command -v git >/dev/null || { echo "FAIL: git is not on PATH"; exit 1; }
echo "betterleaks version: $(betterleaks version </dev/null 2>&1 | head -n 1)"
echo "arguments from: $(cd "$APP_DIR" && python -c "from worker.jobs import secret_tool; print(secret_tool.__file__)" </dev/null | tr -d '\r')"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
repo="$work/repo"
mkdir -p "$repo" "$work/home"
export HOME="$work/home"

# Made up, never issued by anyone: "ghp_" and 36 characters in an obvious pattern.
KEPT="ghp_$(printf '%s' A1b2C3d4E5f6G7h8 I9j0K1l2M3n4O5p6Q7r8)"
GONE="ghp_$(printf '%s' Z9y8X7w6V5u4T3s2 R1q0P9o8N7m6L5k4J3i2)"

g() { git -C "$repo" -c user.name=check -c user.email=check@example.com -c commit.gpgsign=false "$@"; }
g init -q -b main
printf '// settings\nconst token = "%s";\n' "$GONE" > "$repo/old.js"
printf 'hello\n' > "$repo/README.md"
g add -A && g commit -qm "first: a key that is deleted next"
base="$(g rev-parse HEAD)"
g rm -q old.js
printf '// settings\nconst token = "%s";\n' "$KEPT" > "$repo/config.js"
g add -A && g commit -qm "second: the old key is gone, a new one is added"
head="$(g rev-parse HEAD)"
# The same files with no git folder, as an uploaded zip is.
files="$work/files"
mkdir -p "$files"
cp "$repo/config.js" "$repo/README.md" "$files/"

# A second folder whose own config file tells the scanner to ignore everything. Betterleaks must
# not read it (the worker never passes --unsafe-auto-load-config).
hide="$work/hide"
mkdir -p "$hide"
printf 'const token = "%s";\n' "$KEPT" > "$hide/config.js"
printf "[allowlist]\nregexes = ['.*']\npaths = ['.*']\n" > "$hide/.betterleaks.toml"

# The worker's own arguments, one per line, from the tree in SECFLASH_APP_DIR.
args_of() {
  (cd "$APP_DIR" && python - "$@" <<'PY'
import sys
from worker.jobs import secret_tool
kind, root, commits = sys.argv[1], sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else None)
cmd = secret_tool.dir_cmd(root) if kind == "dir" else secret_tool.git_cmd(root, commits)
print("\n".join(cmd))
PY
  ) </dev/null | tr -d '\r'
}

# run <label> <kind> <root> [commits]: writes the report to $work/out.json.
run() {
  local label="$1"; shift
  local args
  mapfile -t args < <(args_of "$@")
  [ "${#args[@]}" -gt 0 ] || { echo "FAIL: could not read the worker's arguments from $APP_DIR"; exit 1; }
  echo "--- $label"
  echo "    ${args[*]}"
  case " ${args[*]} " in *" --validation"*|*"--validate"*)
    echo "FAIL: the arguments ask a key's service; this script must never send a key"; exit 1;;
  esac
  [ "${args[0]}" = "betterleaks" ] || { echo "FAIL: the worker would run ${args[0]}, not betterleaks"; exit 1; }
  "${args[@]}" </dev/null >"$work/out.json" 2>"$work/err.txt"
  local code=$?
  echo "    exit code $code (1 means keys were found)"
  [ "$code" -le 1 ] || sed 's/^/    stderr: /' "$work/err.txt" | head -n 15
  # A raw key anywhere in what the program wrote means --redact did not hold.
  if grep -q -e "$KEPT" -e "$GONE" "$work/out.json" "$work/err.txt"; then
    echo "    FAIL: a key is in the program's output (not redacted)"; redacted=1
  fi
}

# expect <what> <want config.js: yes|no> <want old.js: yes|no>: reads $work/out.json.
expect() {
  python - "$work/out.json" "$@" <<'PY'
import json, sys
path, what, want_kept, want_gone = sys.argv[1:5]
try:
    leaks = json.load(open(path, encoding="utf-8"))
except ValueError:
    print(f"    FAIL: {what}: the output is not JSON"); sys.exit(1)
if not isinstance(leaks, list):
    print(f"    FAIL: {what}: the report is not a list"); sys.exit(1)
files = {
    str(l.get("File", "")).replace("\\", "/").rsplit("/", 1)[-1]
    for l in leaks
    if l.get("RuleID") == "github-pat"
}
for l in leaks:
    shown = {k: l.get(k) for k in ("RuleID", "File", "StartLine", "EndLine", "Commit", "Date", "Match", "Secret")}
    print(f"    found {json.dumps(shown)}")
    print(f"    fields: {', '.join(sorted(l))}")
ok = ("config.js" in files) == (want_kept == "yes") and ("old.js" in files) == (want_gone == "yes")
ok = ok and all(l.get("Secret") == "REDACTED" for l in leaks)
ok = ok and not any("ValidationStatus" in l for l in leaks)
print(f"    {'PASS' if ok else 'FAIL'}: {what}")
sys.exit(0 if ok else 1)
PY
}

fails=0
redacted=0
run "whole history (a code scan of a cloned repo)" git "$repo"
expect "the key in config.js and the key only in the history (old.js) are both found" yes yes || fails=$((fails + 1))
run "the files as they are (an uploaded zip, a GitLab or Bitbucket archive)" dir "$files"
expect "only the key in config.js is found; the deleted one is not in the files" yes no || fails=$((fails + 1))
run "one range of commits (a pull request review)" git "$repo" "$base..$head"
expect "only the key the second commit added is found" yes no || fails=$((fails + 1))
run "a folder whose own .betterleaks.toml ignores everything" dir "$hide"
expect "the folder's own config file is not read: the key is still found" yes no || fails=$((fails + 1))

echo "---"
if [ "$redacted" -ne 0 ]; then
  echo "FAIL: a key was written to the output; --redact did not hold"
  exit 1
fi
if [ "$fails" -eq 0 ]; then
  echo "PASS: all 4 cases, no key in any output, no key's service asked"
else
  echo "FAIL: $fails of 4 cases"
  exit 1
fi
