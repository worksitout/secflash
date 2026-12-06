#!/usr/bin/env bash
# Restores the SecFlash database from a restic snapshot (default: the latest). Replaces the
# current data, so it asks first. Uses: infra/backup/backup.env, restic, docker compose.
# Used by: the owner, for the restore test after install and for real restores.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=/dev/null
. infra/backup/backup.env
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE
# Backblaze B2 and S3 repositories read their keys from the environment: pass on the ones set.
for name in B2_ACCOUNT_ID B2_ACCOUNT_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do
  if [ -n "${!name:-}" ]; then export "${name?}"; fi
done
SNAPSHOT="${1:-latest}"

DOCKER="docker"
docker info >/dev/null 2>&1 || DOCKER="sudo docker"
restic snapshots --host secflash --tag nightly
read -rp "Restore snapshot '$SNAPSHOT' over the current SecFlash database? Type yes: " OK
[ "$OK" = "yes" ] || { echo "Stopped."; exit 1; }

WORK="$(mktemp -d /var/tmp/secflash-restore.XXXXXX)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
restic restore "$SNAPSHOT" --host secflash --target "$WORK"
DUMP="$(find "$WORK" -name secflash.dump | head -1)"
[ -n "$DUMP" ] || { echo "No secflash.dump in that snapshot." >&2; exit 1; }

$DOCKER compose stop api worker worker-light
$DOCKER compose exec -T postgres pg_restore -U secflash -d secflash --clean --if-exists \
  --no-owner < "$DUMP"
$DOCKER compose start api worker worker-light
echo "Restored. Log in and check your apps, issues and settings are there."
echo "Stored API keys only decrypt if .env has the same SECFLASH_SECRET_KEY as before."
