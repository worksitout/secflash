#!/usr/bin/env bash
# Updates SecFlash: pulls the repo, rebuilds the images and restarts. The api runs any new
# database migrations when it starts. Uses: docker-compose.yml, .env. Used by: the owner.
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || { echo "No .env here. Run ./install.sh first." >&2; exit 1; }
if grep -Eq '^SECFLASH_DEV_ALLOW_LOCAL=(1|true|yes)' .env; then
  echo "SECFLASH_DEV_ALLOW_LOCAL is set in .env. Remove it; it is for local development only." >&2
  exit 1
fi
DOCKER="docker"
docker info >/dev/null 2>&1 || DOCKER="sudo docker"
git pull --ff-only
$DOCKER compose up -d --build --remove-orphans
$DOCKER image prune -f >/dev/null
echo "Updated. Logs: $DOCKER compose logs -f api worker"
