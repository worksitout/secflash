#!/usr/bin/env bash
# Restores the SecFlash database from one backup file made in Settings (a .sfbk file). Asks for
# the backup password without showing it and opens the whole file first, so a wrong password or
# a damaged file stops here with nothing changed. Then it stops api, worker and worker-light,
# restores in one transaction, starts the services again and says which .env lines differ from
# the ones saved in the file (names only; values with --show-keys).
# Uses: docker compose (the api image runs core/backup_cli.py; postgres runs pg_restore).
# Used by: the owner, for a restore on this install or a fresh one.
set -euo pipefail

usage() {
  echo "Usage: $0 [--show-keys] <file.sfbk>" >&2
  exit 64
}

SHOW=""
FILE=""
for arg in "$@"; do
  case "$arg" in
    --show-keys) SHOW="--show" ;;
    -*) usage ;;
    *) [ -z "$FILE" ] || usage; FILE="$arg" ;;
  esac
done
[ -n "$FILE" ] || usage
[ -f "$FILE" ] || { echo "No such file: $FILE" >&2; exit 1; }
FILE="$(cd "$(dirname "$FILE")" && pwd)/$(basename "$FILE")"
cd "$(dirname "$0")/../.."

DOCKER="docker"
docker info >/dev/null 2>&1 || DOCKER="sudo docker"
SERVICES="api worker worker-light"

read -rsp "Backup password: " PW
echo
[ -n "$PW" ] || { echo "No password given. Nothing was changed." >&2; exit 1; }

WORK="$(mktemp -d /var/tmp/secflash-restore.XXXXXX)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# The password goes in on standard input (printf is a shell builtin), never on a command line.
open_backup() {
  { printf '%s\n' "$PW"; cat "$FILE"; } \
    | $DOCKER compose run --rm --no-deps -T api python -m core.backup_cli "$@"
}

echo "Opening the backup file..."
if ! open_backup dump > "$WORK/secflash.dump"; then
  echo "Nothing was changed." >&2
  exit 1
fi
# shellcheck disable=SC2086
KEYS="$(open_backup keys $SHOW)"
echo "Values saved in the backup file:"
echo "$KEYS" | sed 's/^/  /'

read -rp "Restore this file over the current SecFlash database? Type yes: " OK
[ "$OK" = "yes" ] || { echo "Stopped. Nothing was changed."; exit 1; }

# shellcheck disable=SC2086
$DOCKER compose stop $SERVICES
RESTORED=1
$DOCKER compose exec -T postgres pg_restore -U secflash -d secflash --clean --if-exists \
  --no-owner --single-transaction < "$WORK/secflash.dump" || RESTORED=0

if [ "$RESTORED" = "1" ]; then
  echo "Restored."
  if echo "$KEYS" | grep -q "DIFFERENT"; then
    echo "Set each line marked DIFFERENT above in .env to the value saved in the file, then run:"
    echo "  $DOCKER compose up -d"
    [ -n "$SHOW" ] || echo "To print the values, run this script again with --show-keys and" \
      "answer no at the question."
    echo "Until then the stored API keys and two-factor secrets can't be read."
  fi
else
  echo "The restore failed and was rolled back: the database is as it was." >&2
fi

# shellcheck disable=SC2086
$DOCKER compose start $SERVICES
[ "$RESTORED" = "1" ] || exit 1
echo "Log in and check your apps, issues and settings are there."
