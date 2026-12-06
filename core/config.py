"""Settings for every SecFlash process, read from the environment or .env.

Uses: pydantic-settings, core.cloud_mode (start-up check).
Used by: api/app (db, security, routes), worker (queue, jobs), core.targets.
"""

import ipaddress
from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from core import cloud_mode


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://secflash:secflash@localhost:5432/secflash"
    # Fernet key (urlsafe base64, 32 bytes) that encrypts stored API keys. Never logged.
    secflash_secret_key: str = Field(default="", repr=False)
    # Dev-only: lets the SSRF guard reach the local fake test site. Never in production.
    secflash_dev_allow_local: bool = False
    # Set by the production docker-compose.yml. With it on, the dev switch above is refused.
    secflash_production: bool = False
    # Public address of this install, used for cookies and links in alerts.
    secflash_base_url: str = "http://localhost:5173"
    # Secure flag on the session cookie. Off only for plain-http local dev.
    cookie_secure: bool = True
    session_days: int = 14
    # Gatus sidecar (uptime). The worker writes its config file; the api reads its status API.
    gatus_url: str = "http://gatus:8080"
    gatus_config_path: str = "/gatus-config/config.yaml"
    # Shared secret Gatus sends with its alert webhook to the api.
    gatus_webhook_token: str = Field(default="", repr=False)
    # Where Gatus reaches the api from inside the compose network.
    api_internal_url: str = "http://api:8000"
    # Where the worker's Chromium loads the dashboard to make a report PDF (core.own_origin):
    # the web service inside the compose network. Empty means secflash_base_url.
    web_internal_url: str = ""
    # Outside heartbeat URL (for example a healthchecks.io ping URL). Empty means off.
    heartbeat_url: str = ""
    # Compose service names. The SSRF guard refuses these as scan targets.
    internal_hostnames: str = (
        "postgres,db,api,worker,web,gatus,caddy,zap,secflash-zap,zap-control,mcp,socket-proxy,n8n"
    )
    worker_poll_seconds: float = 2.0
    # Set by the production docker-compose.yml, which runs worker-light. It then queues the hosting
    # and health checks alone; left off (dev, one worker), the main worker keeps doing it.
    light_worker_runs: bool = False
    # Worker scratch space: collected JS files waiting for the key scan (kept 7 days).
    data_dir: str = "/var/lib/secflash"
    # Uploaded files waiting for their scan (a repo zip or a mobile build file): a folder on a
    # volume the api and the worker both mount, outside any web root. Each file is deleted when
    # its scan ends (app.services.uploads). The cap is for one file; a plan limit may lower it.
    upload_dir: str = "/var/lib/secflash-uploads"
    upload_max_mb: int = Field(default=200, ge=1, le=2000)
    # Backup files SecFlash makes itself (Settings, Backups): a folder on a volume the api and
    # both workers mount. The files are encrypted with the backup password (core.backup_format).
    backup_dir: str = "/var/lib/secflash-backups"
    # nuclei-templates checkout (baked into the worker image, refreshed weekly).
    nuclei_templates_dir: str = "/opt/nuclei-templates"
    # ZAP (deep scan): zap-control runs the ZAP container; the worker writes plans/reports to a
    # volume shared with it, and ZAP routes its traffic back through the worker's guarded proxy.
    zap_control_url: str = ""  # empty: ZAP not set up (the check skips)
    zap_control_token: str = Field(default="", repr=False)
    zap_work_dir: str = "/zap-work"  # shared volume, seen as /zap/wrk inside ZAP
    # host-audit (Lynis + AIDE on the server SecFlash runs on). Empty token: inside checks off.
    host_audit_url: str = ""
    host_audit_token: str = Field(default="", repr=False)
    # Diun (the optional diun compose profile) posts "a newer image is out" to the api with this
    # shared secret, from inside the compose network only. Empty: every such call is refused.
    diun_webhook_token: str = Field(default="", repr=False)
    # The list of images Diun watches, mounted into the api so it can name the tag in use.
    diun_images_path: str = "/etc/secflash/diun-images.yml"
    # Resolvers the look-alike check asks (comma-separated IPs or DoH URLs); "system" uses the
    # server's own resolver, which was too slow for a few hundred lookups.
    lookalike_nameservers: str = "1.1.1.1,9.9.9.9"
    # Networks no scan may reach although they are public (comma-separated CIDRs): the hosted
    # version lists its own boxes and control service here. The SSRF guard refuses them.
    blocked_networks: str = ""
    # The full download address of a list of malware or phishing hosts for the site content watch
    # (worker.jobs.site_watch.listed): a hosts file, one address per line, or a CSV with addresses.
    # Empty means no list is read. The address can hold the list's access key: never logged.
    site_list_url: str = Field(default="", repr=False)
    # The hosted version's management API (app.routes.manage): the box's own token, given to the
    # api service only. Under 32 characters counts as not set, and every call is refused.
    secflash_manage_token: str = Field(default="", repr=False)
    # Hostname other containers reach this worker at (for ZAP's upstream proxy).
    worker_hostname: str = "worker"

    @model_validator(mode="after")
    def _no_dev_switch_in_production(self) -> "Settings":
        if self.secflash_production and self.secflash_dev_allow_local:
            raise ValueError(
                "SECFLASH_DEV_ALLOW_LOCAL is set on a production install. Remove it from .env."
            )
        cloud_mode.check_start(self.secflash_dev_allow_local)
        for net in self.blocked_networks.split(","):
            if net.strip():
                ipaddress.ip_network(net.strip())  # a range nobody can read never starts
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
