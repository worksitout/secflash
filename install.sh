#!/usr/bin/env bash
# SecFlash installer for a server or your own computer: checks Docker, writes .env with random
# secrets (a server: your domain, plus a swap file; a computer: https://secflash.localhost, this
# computer only), then builds and starts docker-compose.yml.
# Uses: docker-compose.yml, .env.example. Used by: the person installing SecFlash,
# tests/test_install_sh.py. Safe to re-run: an existing .env is kept, never overwritten.
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\n== %s\n' "$*"; }
die() { printf '\nError: %s\n' "$*" >&2; exit 1; }
rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-40}"; }
is_wsl() { [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null; }
# Something already listens on this port of this machine (works the same on Linux and macOS).
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
# A Mac, Windows (WSL), or a Linux machine with a desktop installed.
looks_like_a_computer() {
  [ "$OS" = Darwin ] || is_wsl \
    || compgen -G '/usr/share/xsessions/*.desktop' >/dev/null \
    || compgen -G '/usr/share/wayland-sessions/*.desktop' >/dev/null
}
usage() {
  cat <<'USAGE'
Usage: ./install.sh [--local | --server] [--settings-only]
  --local          this computer only, at https://secflash.localhost (Linux, Windows with
                   WSL 2, Mac)
  --server         a Linux server, with your domain or through an SSH tunnel
  --settings-only  write .env and stop; Docker is not touched
Without --local or --server the installer picks by what this machine is, and asks first on
Windows (WSL) and on a Linux machine with a desktop.
USAGE
}

MODE=""; SETTINGS_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --local) MODE=local ;;
    --server) MODE=server ;;
    --settings-only) SETTINGS_ONLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $arg. See ./install.sh --help" ;;
  esac
done
OS="$(uname -s)"

# 0. Processor. The worker image is built from x86-64 releases of its scan tools.
ARCH="$(uname -m)"
# A Mac terminal running under Rosetta reports x86_64 on Apple Silicon; ask the hardware.
if [ "$OS" = Darwin ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then ARCH=arm64; fi
case "$ARCH" in
  x86_64|amd64) ;;
  *)
    # DOCKER_DEFAULT_PLATFORM=linux/amd64 is the person's own choice to build under emulation.
    [ "${DOCKER_DEFAULT_PLATFORM:-}" = "linux/amd64" ] \
      || die "SecFlash needs a 64-bit Intel or AMD processor (x86-64). This machine has $ARCH."
    ;;
esac

# Server or this computer. An existing .env decides, because it is never rewritten. Then the
# flag. Then the machine: a Mac is always a computer; Windows (WSL) and a Linux desktop are asked.
if [ -f .env ]; then
  WANTED="$MODE"; MODE=server
  if grep -q '^SECFLASH_DOMAIN=secflash\.localhost$' .env; then MODE=local; fi
  if [ -n "$WANTED" ] && [ "$WANTED" != "$MODE" ]; then
    say "This folder already holds a $MODE install. Its .env stays as it is."
  fi
elif [ -z "$MODE" ]; then
  MODE=server
  if [ "$OS" = Darwin ]; then
    MODE=local
  elif looks_like_a_computer; then
    read -rp "This looks like your own computer. Install SecFlash for this computer only, at https://secflash.localhost? [Y/n]: " ANSWER || ANSWER=""
    case "$ANSWER" in n|N|no|No|NO) ;; *) MODE=local ;; esac
  fi
fi
if [ "$MODE" = server ] && [ "$OS" = Darwin ]; then
  die "A server install needs Linux. On a Mac run: ./install.sh --local"
fi

# 1. Docker
if [ "$SETTINGS_ONLY" -eq 0 ]; then
  if ! command -v docker >/dev/null 2>&1; then
    [ "$OS" != Darwin ] || die "Docker is missing. Install Docker Desktop, start it, then run ./install.sh again."
    if is_wsl; then
      die "Docker is missing in this WSL terminal. Turn on Docker Desktop, Settings, Resources, WSL integration for this Linux, or install Docker Engine with the compose plugin here. Then run ./install.sh again."
    fi
    [ -r /etc/os-release ] && . /etc/os-release
    [ "${ID:-}" = "ubuntu" ] || die "Docker is missing. Install Docker Engine with the compose plugin, then re-run."
    say "Installing Docker (official apt repository)"
    sudo apt-get update -q
    sudo apt-get install -y -q ca-certificates curl
    sudo install -m 0755 -d /etc/apt/keyrings
    sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
      | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
    sudo apt-get update -q
    sudo apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin
  fi
  docker compose version >/dev/null 2>&1 || die "The Docker compose plugin is missing (docker compose version failed)."
  DOCKER="docker"
  if ! docker info >/dev/null 2>&1; then
    # Docker Desktop on a Mac never needs sudo: if it doesn't answer, it isn't running.
    [ "$OS" != Darwin ] || die "Docker is not running. Start Docker Desktop, then run ./install.sh again."
    DOCKER="sudo docker"
    $DOCKER info >/dev/null 2>&1 \
      || die "Docker is not running. Start Docker Desktop or the Docker service, then run ./install.sh again."
  fi
  if [ "$MODE" = local ]; then
    # On a computer Docker's memory is a Docker Desktop (or WSL) setting, not the machine's RAM.
    MEM="$($DOCKER info --format '{{.MemTotal}}' 2>/dev/null || echo 0)"
    case "$MEM" in ''|*[!0-9]*) MEM=0 ;; esac
    if [ "$MEM" -gt 0 ] && [ "$MEM" -lt 3650000000 ]; then
      die "Docker has $((MEM / 1048576)) MB of memory. SecFlash needs 4 GB, and 6 GB to run ZAP scans. Set it in Docker Desktop, Settings, Resources (with WSL 2: the memory= line in .wslconfig), then run ./install.sh again."
    fi
  fi
fi

# 2 and 3. Domain and .env
if [ -f .env ]; then
  say "Keeping the existing .env"
  # Installs from before host-audit: add its token so the inside server checks work.
  grep -q '^HOST_AUDIT_TOKEN=' .env || echo "HOST_AUDIT_TOKEN=$(rand 40)" >> .env
  # Installs from before Diun's notices came into SecFlash: add the token Diun sends with them.
  grep -q '^DIUN_WEBHOOK_TOKEN=' .env || echo "DIUN_WEBHOOK_TOKEN=$(rand 40)" >> .env
  grep -Eq '^SECFLASH_DEV_ALLOW_LOCAL=(1|true|yes)' .env \
    && die "SECFLASH_DEV_ALLOW_LOCAL is set in .env. That switch is for local development only. Remove it."
else
  if [ "$MODE" = local ]; then
    # Your own computer: the dashboard at https://secflash.localhost (Caddy makes the certificate
    # for that name itself), listening on this computer only. Scans work as on a server: the
    # target guard still reaches public addresses only.
    DOMAIN="secflash.localhost"; SITE_ADDRESS="$DOMAIN"; TRUSTED_PROXIES="127.0.0.1/32"
    HTTP_BIND="127.0.0.1:80"; HTTPS_BIND="127.0.0.1:443"; BASE_URL="https://$DOMAIN"
    # shellcheck disable=SC2034  # Caddy's normal certificate handling
    TLS_MODE=default
    if port_busy 80 || port_busy 443; then
      HTTP_BIND="127.0.0.1:8088"; HTTPS_BIND="127.0.0.1:8443"; BASE_URL="https://$DOMAIN:8443"
      say "Port 80 or 443 is in use on this computer, so SecFlash will be at $BASE_URL"
    fi
  else
  # The server settings. Kept at their old indent so the block reads the same as before.
  # A domain is optional. Without one SecFlash listens only on this server itself and is opened
  # through an SSH tunnel; a domain can be set later in .env.
  read -rp "Domain for SecFlash (press Enter to install without one): " DOMAIN
  [ -z "$DOMAIN" ] || [[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "That doesn't look like a domain: $DOMAIN"

  SITE_ADDRESS="$DOMAIN"; HTTP_BIND=80; HTTPS_BIND=443; TRUSTED_PROXIES="127.0.0.1/32"
  BASE_URL="https://$DOMAIN"; TLS_MODE=default
  PORTS_TAKEN=0
  ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq '(^|:)(80|443)$' && PORTS_TAKEN=1
  if [ -z "$DOMAIN" ]; then
    # No domain: on this server's own public address with HTTPS (Let's Encrypt issues
    # certificates for IP addresses), or private, opened through an SSH tunnel.
    # No `ip` command (a minimal image): no address found, so the tunnel install, not a stop.
    IP="$({ ip -4 route get 1.1.1.1 2>/dev/null || true; } | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')"
    HOW=2
    if [ -n "$IP" ] && [ "$PORTS_TAKEN" -eq 0 ] \
      && ! [[ "$IP" =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; then
      echo "Without a domain, SecFlash can be opened in two ways:"
      echo "  1) at https://$IP, from any browser"
      echo "  2) private: only through an SSH tunnel from your own computer"
      read -rp "Choose 1 or 2 [1]: " HOW
      HOW="${HOW:-1}"
      [ "$HOW" = 1 ] || [ "$HOW" = 2 ] || die "Choose 1 or 2."
    fi
    if [ "$HOW" = 1 ]; then
      SITE_ADDRESS="$IP"; BASE_URL="https://$IP"; TLS_MODE=ip
    else
      SITE_ADDRESS=":80"; HTTP_BIND="127.0.0.1:3007"; HTTPS_BIND="127.0.0.1:3008"
      BASE_URL="http://localhost:3007"
    fi
  fi
  if [ -n "$DOMAIN" ] && [ "$PORTS_TAKEN" -eq 1 ]; then
    say "Something on this server already uses port 80 or 443 (another reverse proxy?)"
    echo "SecFlash will listen on 127.0.0.1:8088 instead. Point your existing proxy at it,"
    echo "for example in Caddy:  $DOMAIN { reverse_proxy 127.0.0.1:8088 }"
    echo "That proxy must send X-Forwarded-For (Caddy, nginx and Traefik do by default)."
    SITE_ADDRESS=":80"; HTTP_BIND="127.0.0.1:8088"; HTTPS_BIND="127.0.0.1:8443"
    TRUSTED_PROXIES="private_ranges"
  fi
  fi  # server settings

  FERNET="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_')"
  umask 077
  cat > .env <<ENV
# Written by install.sh on $(date -u +%Y-%m-%d). Save a copy in your password manager:
# backups don't include this file, and without SECFLASH_SECRET_KEY stored API keys and
# two-factor secrets can't be decrypted after a restore.
POSTGRES_PASSWORD=$(rand 40)
SECFLASH_SECRET_KEY=$FERNET
SECFLASH_DOMAIN=$DOMAIN
SECFLASH_BASE_URL=$BASE_URL
GATUS_WEBHOOK_TOKEN=$(rand 40)
ZAP_CONTROL_TOKEN=$(rand 40)
HOST_AUDIT_TOKEN=$(rand 40)
DIUN_WEBHOOK_TOKEN=$(rand 40)
SITE_ADDRESS=$SITE_ADDRESS
HTTP_BIND=$HTTP_BIND
HTTPS_BIND=$HTTPS_BIND
TLS_MODE=$TLS_MODE
TRUSTED_PROXIES=$TRUSTED_PROXIES
# Outside heartbeat (for example a healthchecks.io ping URL). Empty means off.
HEARTBEAT_URL=
ENV
  say "Wrote .env. Copy it into your password manager now."
fi
if [ "$SETTINGS_ONLY" -eq 1 ]; then
  say "Settings only: .env is in place and nothing was started."
  exit 0
fi

# 5. Swap (safety net on a 4 GB server; a computer's memory is Docker's own setting)
if [ "$MODE" = server ] && [ "$(swapon --noheadings 2>/dev/null | wc -l)" -eq 0 ] && [ ! -e /swapfile ]; then
  say "Adding a 4 GB swap file"
  sudo fallocate -l 4G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

# 6 and 7. Build and start. The api runs the database migrations when it starts.
say "Building and starting SecFlash (the first build takes a few minutes)"
$DOCKER compose up -d --build

say "Pulling the OWASP ZAP image for deep scans (about 1.6 GB, one time; optional)"
# Same pinned reference as ZAP_IMAGE in docker-compose.yml.
$DOCKER pull zaproxy/zap-stable:2.16.1@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab || echo "ZAP image not pulled; it will pull on the first deep scan."

say "Waiting for the api"
for _ in $(seq 1 60); do
  if $DOCKER compose exec -T api python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health')" >/dev/null 2>&1; then
    . ./.env
    if [ "$MODE" = local ]; then
      say "SecFlash is running. Open $SECFLASH_BASE_URL and create your login."
      echo "The first time, your browser warns about the certificate: it was made on this computer"
      echo "for secflash.localhost. Accept it for this site."
      echo "The dashboard listens on this computer only."
      exit 0
    fi
    if [ -n "$SECFLASH_DOMAIN" ]; then
      say "SecFlash is running. Open https://$SECFLASH_DOMAIN and create your login."
      echo "Firewall: allow only 22 (SSH, keys only), 80 and 443. Postgres and Gatus are not exposed."
    elif [ "${TLS_MODE:-default}" = ip ]; then
      say "SecFlash is running. Open $SECFLASH_BASE_URL and create your login."
      echo "The first page load can take up to a minute while the HTTPS certificate is issued."
      echo "Firewall: allow only 22 (SSH, keys only), 80 and 443. Postgres and Gatus are not exposed."
    else
      say "SecFlash is running. On your own computer, run this and leave it open:"
      echo "  ssh -N -L 3007:localhost:3007 $(whoami)@$(hostname -I 2>/dev/null | awk '{print $1}')"
      echo "Then open http://localhost:3007 in your browser and create your login."
      echo "Firewall: allow only 22 (SSH, keys only). SecFlash is not reachable from the internet."
    fi
    exit 0
  fi
  sleep 2
done
die "The api did not come up. Check: $DOCKER compose logs api"
