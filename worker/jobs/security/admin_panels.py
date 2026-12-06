"""Admin panels open to the internet: one GET each for a short fixed list of well-known admin
paths (database tools, CMS and framework back-offices, the Tomcat manager) and of AI and vector
tools (Ollama, Qdrant, Chroma, Weaviate, Open WebUI, Gradio, Jupyter), reported only when the
answer is clearly that panel or tool (its title or another fingerprint), never a guess from a
200. A site that answers every path (soft 404) is compared with a random path's answer first.
Never logs in, never submits a form, never sends a password, never anything but a GET.

Paths the exposed files check or re_probe already ask for (.env, server-status, phpinfo, actuator,
telescope, the Symfony profiler...) are left out. Nuclei's panel templates use the `panel` tag,
which is not in infra/nuclei/allowed-tags.txt, so they don't repeat this.
Every request goes through the SSRF guard pinned to the app's host (rule 14), with the app's
custom request header; paths the owner excluded from the scan scope are skipped and keep their
findings. Only the panel's name, status and page title are stored.
Uses: core.scope, core.targets, worker.jobs.app_header, worker.jobs.security.exposed (soft-404
baseline), worker.jobs.save. Used by: worker.jobs (kind "admin_panels").
"""

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from core.findings import Category, FindingIn, Severity
from core.scope import in_scope, parse_patterns
from core.targets import TargetBlocked, check_url_resolved, get_capped, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.save import save
from worker.jobs.security.exposed import _fingerprint, soft404_baseline

SOURCE = "admin_panels"
MAX_BODY = 64_000


@dataclass(frozen=True)
class Panel:
    slug: str  # check_id is admin_panel.<slug>
    name: str
    # What proves it is this panel: a regex over the status line's headers and the first 64 KB.
    signature: str
    severity: Severity
    # Statuses that may carry the proof (most panels answer 200; Tomcat's manager asks for a
    # password with 401 and names itself in the realm).
    statuses: tuple[int, ...] = (200,)
    # False for a tool whose own API answered this GET with no login at all (an AI or vector
    # tool): the finding then says the data is open, not that a login page is.
    login: bool = True


# AI and vector tools, each known by what its own read-only address answers. Ollama's, Qdrant's
# and Weaviate's answers are from their API docs (read 2026-11-10); Chroma's, Open WebUI's,
# Gradio's and Jupyter's are from the projects' source and not checked against a running one.
# The four APIs answer only when no key is set, so a match means anyone can read and change what
# they hold. Ollama has no login to set at all.
AI_TOOLS: dict[str, tuple[Panel, ...]] = {
    "/api/tags": (
        Panel(
            "ollama",
            "Ollama",
            r"(?s)\n\n\s*\{\s*\"models\"\s*:\s*\[\s*(\]|\{\s*\"name\"\s*:.*\"digest\")",
            Severity.medium,
            login=False,
        ),
    ),
    "/collections": (
        Panel(
            "qdrant",
            "Qdrant",
            r"(?s)\n\n\s*\{(?=.*\"result\"\s*:\s*\{\s*\"collections\"\s*:\s*\[)"
            r"(?=.*\"status\"\s*:\s*\"ok\")(?=.*\"time\"\s*:)",
            Severity.medium,
            login=False,
        ),
    ),
    "/api/v2/heartbeat": (
        Panel(
            "chroma", "Chroma", r"\"nanosecond heartbeat\"\s*:\s*\d", Severity.medium, login=False
        ),
    ),
    "/v1/meta": (
        Panel(
            "weaviate",
            "Weaviate",
            r"(?s)\n\n\s*\{(?=.*\"hostname\"\s*:)(?=.*\"modules\"\s*:)(?=.*\"version\"\s*:)",
            Severity.medium,
            login=False,
        ),
    ),
    "/api/config": (
        Panel("open_webui", "Open WebUI", r"\"name\"\s*:\s*\"Open WebUI\"", Severity.info),
    ),
    "/config": (
        Panel(
            "gradio",
            "Gradio app",
            r"(?s)\n\n\s*\{(?=.*\"components\"\s*:\s*\[)(?=.*\"is_colab\"\s*:)",
            Severity.info,
        ),
    ),
    "/login": (
        Panel(
            "jupyter",
            "Jupyter",
            r"(?i)<title>[^<]*Jupyter|id=\"jupyter-config-data\"",
            Severity.medium,
        ),
    ),
}

# path -> panels that can answer there. Database tools and server managers are "fix soon": a
# login is the only thing between the internet and the data. A CMS or framework's own login at
# its standard address is "good to know": expected, but worth putting behind more than a password.
PANELS: dict[str, tuple[Panel, ...]] = {
    "/phpmyadmin/": (
        Panel(
            "phpmyadmin",
            "phpMyAdmin",
            r"(?i)<title>[^<]*phpMyAdmin|name=\"pma_username\"",
            Severity.medium,
        ),
    ),
    "/adminer.php": (
        Panel(
            "adminer",
            "Adminer",
            r"(?i)<title>[^<]*Adminer|name=\"auth\[driver\]\"",
            Severity.medium,
        ),
    ),
    "/pgadmin4/login": (Panel("pgadmin", "pgAdmin", r"(?i)<title>[^<]*pgAdmin", Severity.medium),),
    "/manager/html": (
        Panel(
            "tomcat_manager",
            "Tomcat manager",
            r"(?i)realm=\"Tomcat Manager Application\"|<title>[^<]*Tomcat Web Application Manager",
            Severity.medium,
            statuses=(200, 401),
        ),
    ),
    "/_/": (
        Panel(
            "pocketbase",
            "PocketBase admin",
            r"(?i)<title>[^<]*PocketBase",
            Severity.medium,
        ),
    ),
    "/admin": (
        Panel("strapi", "Strapi admin", r"(?i)<title>[^<]*Strapi Admin", Severity.info),
        Panel("directus", "Directus admin", r"(?i)<title>[^<]*Directus", Severity.info),
    ),
    "/admin/login/": (
        Panel(
            "django_admin",
            "Django admin",
            r"(?i)Django (?:site )?administration|<title>[^<]*Django site admin",
            Severity.info,
        ),
    ),
    "/wp-login.php": (
        Panel(
            "wordpress_login",
            "WordPress login",
            r"(?i)id=\"loginform\"[^>]*wp-login\.php|wp-login\.php[^>]*id=\"loginform\"",
            Severity.info,
        ),
    ),
    "/administrator/": (
        Panel(
            "joomla_admin",
            "Joomla administrator",
            r"(?i)content=\"Joomla!|com_login",
            Severity.info,
        ),
    ),
    "/nova/login": (
        Panel("laravel_nova", "Laravel Nova", r"(?i)Laravel Nova|/vendor/nova/", Severity.info),
    ),
    **AI_TOOLS,
}

_TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def _title(text: str) -> str:
    m = _TITLE.search(text)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def match(path: str, status: int, headers: httpx.Headers, body: bytes) -> Panel | None:
    """The panel this answer clearly is, or None."""
    text = "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n\n" + body.decode("latin-1")
    for panel in PANELS.get(path, ()):
        if status in panel.statuses and re.search(panel.signature, text):
            return panel
    return None


def finding(panel: Panel, url: str, status: int, title: str) -> FindingIn:
    if panel.login:
        summary = (
            f"{url} answers with the {panel.name} page. Anyone can reach its login and try "
            "passwords; a hole in the panel itself reaches whatever it manages."
        )
        fix = (
            "Put it behind a VPN, an IP allow list or your host's access protection, or remove "
            "it if nobody uses it. Keep the login on strong passwords and two-factor."
        )
    else:
        summary = (
            f"{url} answers as {panel.name} without asking for a key or a login. Anyone can "
            "read what it holds, and its other addresses let them change or delete it."
        )
        fix = (
            "Put it behind a VPN, an IP allow list or your host's access protection, and turn on "
            "its API key if it has one. Don't publish its port or route."
        )
    return FindingIn(
        check_id=f"admin_panel.{panel.slug}",
        category=Category.security,
        severity=panel.severity,
        title=f"{panel.name} is open to the internet",
        location=url,
        summary=summary,
        evidence={"status": status, "panel": panel.name, "page_title": title},
        fix=fix,
    )


def check_panels(
    client: httpx.Client, base: str, skip: list[str] | None = None
) -> tuple[list[FindingIn], dict[str, object]]:
    """Ask each path once (paths in skip are left out) and report the clear matches."""
    baseline = soft404_baseline(client, base)
    out: list[FindingIn] = []
    asked = 0
    for path in PANELS:
        url = base + path
        if skip and url in skip:
            continue
        try:
            r, body = get_capped(client, url, MAX_BODY)
        except (httpx.HTTPError, TargetBlocked):
            continue
        asked += 1
        soft = baseline.get("soft404") and r.status_code == 200
        if soft and _fingerprint(body) == baseline.get("fp"):
            continue
        panel = match(path, r.status_code, r.headers, body)
        if panel is not None:
            out.append(finding(panel, url, r.status_code, _title(body.decode("latin-1"))))
    return out, {"asked": asked, "soft404": bool(baseline.get("soft404"))}


def run_admin_panels(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    base = app_url.rstrip("/")
    try:
        check_url_resolved(base + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    excl = parse_patterns(app.scope_exclude)
    # Include patterns are about pages; an admin path is asked unless the owner excluded it.
    skipped = [base + p for p in PANELS if not in_scope(base + p, [], excl)]
    host = urlsplit(base).hostname or ""
    with guarded_client(
        app.allowed_ports,
        timeout=15,
        max_redirects=3,
        only_hosts=[host],
        scoped_header=header_for(app),
    ) as client:
        findings, data = check_panels(client, base, skipped)
    save(
        ctx,
        SOURCE,
        findings,
        {**data, "excluded": len(skipped)},
        # An excluded path wasn't asked, so its finding stays open.
        unchecked_pages=skipped,
    )
