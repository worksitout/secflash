# Gatus (uptime, SSL and domain expiry)

Gatus runs as a sidecar, unchanged (Apache-2.0). We don't keep a hand-written config:
the worker writes `config.yaml` into the shared `gatus-config` volume from the apps
table every 30 seconds when something changed (`worker/jobs/uptime.py`), and Gatus
reloads it on its own.

What the generated config holds:

- availability, `apps/app-<id>`: `[CONNECTED] == true` and `[STATUS] < 400`, nothing else,
  every minute unless a slower timing was saved. This alone is the uptime percent and the
  up/down state. `[CONNECTED]` is needed: Gatus leaves the status at 0 when nothing answers,
  and 0 is under 400. Response time is recorded on every check without a condition;
- expiry, `expiry/cert-<id>` (https) and `expiry/domain-<id>` (a domain name), hourly:
  `[CERTIFICATE_EXPIRATION] > 336h` and `[DOMAIN_EXPIRATION] > 720h`, one each. Gatus refuses
  an interval under 5 minutes on an endpoint reading domain expiry, which is why it can't sit
  in the availability check;
- apps the SSRF guard refuses are left out, all their endpoints with them;
- `self/secflash-api`: Gatus watches the app itself;
- `self/heartbeat`: when `HEARTBEAT_URL` is set (for example a healthchecks.io ping URL),
  Gatus calls it every 5 minutes; if the server dies the pings stop and that outside
  service emails you;
- a custom alert to `POST /api/hooks/gatus` (with `GATUS_WEBHOOK_TOKEN`). On availability:
  after 3 failed checks and again when the app recovers; the api turns it into an
  `uptime.down` finding, which feeds the alert feed. Leave that alert's fields alone: Gatus
  forgets a triggered alert when they change, and the open issue would never close. On
  expiry: after 2 failed checks, when it recovers, and once a day while it keeps failing.
  That one only queues the `expiry_check` job (`worker/jobs/tls.py`), which reads the
  certificate and domain itself, because a site that's down or a failed lookup fails these
  endpoints too. The job raises the same issues as a scan (SF-SEC-204, SF-SEC-205,
  SF-EML-201).

Gatus stores its history in SQLite in the `gatus-data` volume. Its port is never
published; the api reads it at `http://gatus:8080` inside the compose network.
