# Deploying SecFlash

How to put SecFlash on your own server under your own domain. In the steps below,
`secflash.your-domain.example` stands for the address you pick and `your-server-ip` for the
server's public address. Every step needs your hands (server access, DNS, passwords); nothing in
the repo does it for you.

## What runs

`docker-compose.yml` starts eight containers that stay up: `postgres` (16.15), `api` (the
dashboard's API and the MCP server), `worker` (Chromium + Nuclei and the other scan tools,
one heavy job at a time), `worker-light` (short jobs: alerts, machine health, hosting and
hourly checks), `gatus` (uptime), `web` (Caddy: HTTPS, the built dashboard, `/api` and MCP
proxied to the api), `zap-control` and `host-audit`. `work-init` runs once at start to set
folder permissions and exits. Only `web` publishes ports. Memory caps add up to about
3.6 GB worst case (worker 1.5 GB during a page visit); idle is far lower.

- **Own Postgres container.** The compose file ships SecFlash's own Postgres (about 50 MB
  idle), so the install is self-contained.
- **ZAP runs only for a deep scan.** `zap-control` holds the Docker socket and can do one
  thing: run the fixed ZAP image as the container `secflash-zap`, then remove it. The
  worker calls it with a token and never gets the raw socket. ZAP's
  Java heap is capped at 1 GB, and its container gets that plus 1 GB on top of the caps
  above while it runs.
- **Inside server checks.** `host-audit` reads the host's files read-only (Lynis, AIDE,
  machine health, containers, packages, accounts). It has no Docker socket. Remove the
  service or leave `HOST_AUDIT_TOKEN` empty to switch the inside checks off.
- **MCP** is part of the api. There is no extra container for it.
- **Optional protections.** `crowdsec` and `diun` are compose profiles, off unless named
  in `COMPOSE_PROFILES` in `.env`. The server page shows the commands; SecFlash never
  starts them for you.
- **Scanner updates.** The image build installs a pinned nuclei-templates release (checksum
  checked); after that the worker refreshes the templates once a week by itself
  (`worker/maintenance.py`). retire.js and gitleaks data are vendored in `worker/data/`
  and update with the repo (`./update.sh`).

## Steps

1. **DNS.** At your DNS provider, an `A` record for `secflash.your-domain.example` pointing to
   `your-server-ip`, and an `AAAA` record for the IPv6 address if the server has one. If the provider
   offers a proxy (Cloudflare's orange cloud, for example), turn it off for this record so
   Caddy can get its certificate.
2. **Firewall.** Your hosting provider's firewall (if it has one) plus `ufw` on the server:
   allow 22 (SSH keys only), 80, 443. Nothing else. Postgres and Gatus are never published.
3. **Install.**
   ```
   sudo git clone https://github.com/worksitout/secflash /opt/secflash
   cd /opt/secflash && sudo ./install.sh
   ```
   It asks for the domain, writes `.env` (save a copy in your password manager now),
   adds a 4 GB swap file if there's none, builds and starts everything, and pulls the
   ZAP image (about 1.6 GB, one time). If another reverse proxy already holds port 80 or
   443, it binds SecFlash to `127.0.0.1:8088` and prints the line to add to that proxy.
   That proxy must pass `X-Forwarded-For` (Caddy, nginx and Traefik do by default); `.env` gets `TRUSTED_PROXIES=private_ranges` so login limits
   see each visitor's own address, not the proxy's.
4. **First login.** Open `https://secflash.your-domain.example`, create the admin account, scan the
   two-factor QR code, save the recovery codes.
5. **Integrations.** Integrations has a card per service, each with where to get
   the key (steps and links), the fields, and a Test button: Google (PageSpeed Insights +
   CrUX), the code hosts (GitHub, GitLab, Bitbucket), the issue trackers (GitHub Issues,
   Linear, Jira), the hosting accounts, and where alerts go (Slack, Discord, Microsoft Teams,
   PagerDuty, email, ntfy, Telegram, a JSON webhook). Alerts → What to alert on picks which
   alerts are made; Send test alert at the top of the Alerts page checks that alerts arrive.
   Settings → Notifications picks what each channel gets (apps, kinds, severity, quiet hours,
   rate limit), and has the weekly digest (day, hour, channels; people opt in to its email
   under Settings → Account).
6. **Heartbeat.** The Healthchecks.io card in Integrations: a free check with a
   5-minute period. (`HEARTBEAT_URL=` in `.env` still works and is used when the card is
   empty.)
7. **Backups.** See `infra/backup/README.md`: restic to any off-site storage, nightly timer.
8. **Restore test.** Once, on a scratch server or local Docker (`infra/backup/README.md`).
9. **First app.** Add `https://secflash.your-domain.example` in Apps and run a report. It should pass its
   own checks; fix what it finds.

## Updating

`sudo ./update.sh`: pulls the repo, rebuilds, restarts and removes old images. The api runs
new migrations when it starts. Image versions are pinned in `docker-compose.yml` and the Dockerfiles.

## Safety switches

- `docker-compose.yml` sets `SECFLASH_PRODUCTION=1`. With it, the api and the workers refuse
  to start if `SECFLASH_DEV_ALLOW_LOCAL` is set, and `install.sh` / `update.sh` refuse too.
- Caddy sends HSTS, a strict Content-Security-Policy and the other security headers.
