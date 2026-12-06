#!/usr/bin/env bash
# Nightly encrypted backup: dumps the SecFlash database (and n8n's, if N8N_DB_* is set),
# sends the dumps to the Hetzner Storage Box with restic, keeps 14 daily snapshots.
# On success it writes the time to /var/lib/secflash/backup-last-ok, which the Server page's
# Verify reads (read-only, through host-audit).
# A Backblaze B2 or S3 repository works too: its keys in backup.env are passed on to restic.
# Uses: infra/backup/backup.env, docker compose, restic. Used by: secflash-backup.timer.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=/dev/null
. infra/backup/backup.env
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE
# Backblaze B2 and S3 repositories read their keys from the environment: pass on the ones set.
for name in B2_ACCOUNT_ID B2_ACCOUNT_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do
  if [ -n "${!name:-}" ]; then export "${name?}"; fi
done

DOCKER="docker"
docker info >/dev/null 2>&1 || DOCKER="sudo docker"
WORK="$(mktemp -d /var/tmp/secflash-backup.XXXXXX)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# Dump to a file first, so a failed dump fails the run instead of saving half a backup.
$DOCKER compose exec -T postgres pg_dump -U secflash -Fc secflash > "$WORK/secflash.dump"
if [ -n "${N8N_DB_CONTAINER:-}" ]; then
  $DOCKER exec "$N8N_DB_CONTAINER" pg_dump -U "${N8N_DB_USER:-n8n}" -Fc "${N8N_DB_NAME:-n8n}" \
    > "$WORK/n8n.dump"
fi

restic backup --quiet --tag nightly --host secflash "$WORK"
restic forget --quiet --tag nightly --host secflash --keep-daily 14 --prune
STAMP_DIR="${SECFLASH_STAMP_DIR:-/var/lib/secflash}"
mkdir -p "$STAMP_DIR" 2>/dev/null || true
date -u +%FT%TZ > "$STAMP_DIR/backup-last-ok" 2>/dev/null || true
echo "backup ok $(date -u +%FT%TZ)"
