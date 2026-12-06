"""The Tech stack list of the Inventory page: what an app is built on, from what the scans stored:
the packages in its repo, the mobile framework the code scan found, the build tool its JavaScript
gives away, its response headers, the firewall check, its certificate, its mail records and the
payment scripts on its pages. Each row
says how we know; a thing two sources agree on is one row. Nothing here scans.
Uses: nothing (plain data in, plain rows out). Used by: app.services.inventory_lists.
"""

from collections.abc import Iterable
from typing import Any

FRAMEWORK = "Framework"
DATABASE = "Database"
LANGUAGE = "Language"
MOBILE = "Mobile framework"
PACKAGES_HOW = "Package list"
JS_HOW = "the site's JavaScript"
HEADERS_HOW = "Response headers"

# Package name to (what it is, its name, whether the row shows the version).
PACKAGES: dict[str, tuple[str, str, bool]] = {
    "next": (FRAMEWORK, "Next.js", True),
    "nuxt": (FRAMEWORK, "Nuxt", True),
    "@sveltejs/kit": (FRAMEWORK, "SvelteKit", True),
    "@remix-run/react": (FRAMEWORK, "Remix", True),
    "astro": (FRAMEWORK, "Astro", True),
    "@angular/core": (FRAMEWORK, "Angular", True),
    "vue": (FRAMEWORK, "Vue", True),
    "react": (FRAMEWORK, "React", True),
    "svelte": (FRAMEWORK, "Svelte", True),
    "express": (FRAMEWORK, "Express", True),
    "fastify": (FRAMEWORK, "Fastify", True),
    "hono": (FRAMEWORK, "Hono", True),
    "@nestjs/core": (FRAMEWORK, "NestJS", True),
    "django": (FRAMEWORK, "Django", True),
    "flask": (FRAMEWORK, "Flask", True),
    "fastapi": (FRAMEWORK, "FastAPI", True),
    "rails": (FRAMEWORK, "Ruby on Rails", True),
    "laravel/framework": (FRAMEWORK, "Laravel", True),
    "symfony/framework-bundle": (FRAMEWORK, "Symfony", True),
    "github.com/gin-gonic/gin": (FRAMEWORK, "Gin", True),
    "pg": (DATABASE, "PostgreSQL", False),
    "postgres": (DATABASE, "PostgreSQL", False),
    "psycopg": (DATABASE, "PostgreSQL", False),
    "psycopg2": (DATABASE, "PostgreSQL", False),
    "psycopg2-binary": (DATABASE, "PostgreSQL", False),
    "asyncpg": (DATABASE, "PostgreSQL", False),
    "mysql2": (DATABASE, "MySQL", False),
    "mongoose": (DATABASE, "MongoDB", False),
    "mongodb": (DATABASE, "MongoDB", False),
    "pymongo": (DATABASE, "MongoDB", False),
    "redis": (DATABASE, "Redis", False),
    "ioredis": (DATABASE, "Redis", False),
    "better-sqlite3": (DATABASE, "SQLite", False),
    "@supabase/supabase-js": (DATABASE, "Supabase", False),
    "firebase": (DATABASE, "Firebase", False),
    "firebase-admin": (DATABASE, "Firebase", False),
    "prisma": ("Database tool", "Prisma", False),
    "@prisma/client": ("Database tool", "Prisma", False),
    "drizzle-orm": ("Database tool", "Drizzle", False),
    "sqlalchemy": ("Database tool", "SQLAlchemy", False),
    "stripe": ("Payments", "Stripe", False),
    "@stripe/stripe-js": ("Payments", "Stripe", False),
    "next-auth": ("Login", "Auth.js", False),
    "@auth/core": ("Login", "Auth.js", False),
    "@clerk/nextjs": ("Login", "Clerk", False),
    "passport": ("Login", "Passport", False),
    "@sentry/node": ("Error tracking", "Sentry", False),
    "@sentry/react": ("Error tracking", "Sentry", False),
    "@sentry/nextjs": ("Error tracking", "Sentry", False),
    "sentry-sdk": ("Error tracking", "Sentry", False),
    "openai": ("AI", "OpenAI", False),
    "anthropic": ("AI", "Anthropic", False),
    "@anthropic-ai/sdk": ("AI", "Anthropic", False),
}

LANGUAGES = {
    "npm": "JavaScript",
    "PyPI": "Python",
    "Go": "Go",
    "Maven": "Java",
    "RubyGems": "Ruby",
    "crates.io": "Rust",
    "Packagist": "PHP",
    "NuGet": ".NET",
    "Pub": "Dart",
    "Hex": "Elixir",
}

BUILD_TOOLS: dict[str, tuple[str, str]] = {
    "next": (FRAMEWORK, "Next.js"),
    "nuxt": (FRAMEWORK, "Nuxt"),
    "sveltekit": (FRAMEWORK, "SvelteKit"),
    "angular": (FRAMEWORK, "Angular"),
    "vite": ("Build tool", "Vite"),
    "cra": ("Build tool", "Create React App"),
    "webpack": ("Build tool", "webpack"),
}

# Response header to (what it is, its name). Any value counts.
EDGES: dict[str, tuple[str, str]] = {
    "cf-ray": ("CDN and firewall", "Cloudflare"),
    "x-vercel-id": ("Hosting", "Vercel"),
    "x-nf-request-id": ("Hosting", "Netlify"),
    "fly-request-id": ("Hosting", "Fly.io"),
    "x-render-origin-server": ("Hosting", "Render"),
    "x-github-request-id": ("Hosting", "GitHub Pages"),
    "x-amz-cf-id": ("CDN", "Amazon CloudFront"),
    "x-fastly-request-id": ("CDN", "Fastly"),
    "x-sucuri-id": ("CDN and firewall", "Sucuri"),
    "x-iinfo": ("CDN and firewall", "Imperva"),
}
EDGE_SERVERS = {"cloudflare", "vercel", "netlify"}  # a Server header that only repeats the edge

# End of a mail host to who runs it.
MAIL_HOSTS = {
    "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace",
    "outlook.com": "Microsoft 365",
    "protection.outlook.com": "Microsoft 365",
    "icloud.com": "iCloud Mail",
    "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail",
    "messagingengine.com": "Fastmail",
    "protonmail.ch": "Proton Mail",
    "mailgun.org": "Mailgun",
    "sendgrid.net": "SendGrid",
    "amazonaws.com": "Amazon SES",
}
PAYMENT_COMPANIES = {"Stripe", "PayPal", "Braintree", "Adyen", "Klarna", "Square"}


class Stack:
    """Rows in the order first found. The same thing found twice is one row, with both sources."""

    def __init__(self) -> None:
        self.rows: dict[str, dict[str, str]] = {}

    def add(self, what: str, found: str, how: str, *, key: str | None = None) -> None:
        name = (key or found).lower()
        seen = self.rows.get(name)
        if seen is None:
            self.rows[name] = {"what": what, "found": found, "how": how}
        elif how.lower() not in seen["how"].lower():
            seen["how"] = f"{seen['how']} and {how[0].lower()}{how[1:]}"


def _from_packages(stack: Stack, packages: Iterable[tuple[str, str, str, str]]) -> None:
    rows = list(packages)
    names = {name.lower() for _, name, _, _ in rows}
    for ecosystem in sorted({r[0] for r in rows}):
        language = LANGUAGES.get(ecosystem)
        if language == "JavaScript" and "typescript" in names:
            language = "TypeScript"
        if language:
            stack.add(LANGUAGE, language, PACKAGES_HOW)
    for _, name, version, exposure in sorted(rows, key=lambda r: (r[1].lower(), r[2])):
        known = PACKAGES.get(name.lower())
        if known is None or exposure == "dev":
            continue
        what, label, versioned = known
        shown = f"{label} {version}" if versioned and version else label
        stack.add(what, shown, PACKAGES_HOW, key=label)


def _from_bundle(stack: Stack, data: dict[str, Any]) -> None:
    known = BUILD_TOOLS.get(str(data.get("framework") or ""))
    if known is not None:
        stack.add(known[0], known[1], JS_HOW[0].upper() + JS_HOW[1:], key=known[1])


def edge_of(headers: dict[str, Any]) -> tuple[str, str] | None:
    """(what, name) of the first edge these response headers show."""
    for header, found in EDGES.items():
        if header in headers:
            return found
    server = str(headers.get("server") or "").strip().lower()
    return ("Hosting", "Vercel") if server == "vercel" else None


def _from_headers(stack: Stack, data: dict[str, Any]) -> None:
    pages = data.get("pages")
    for page in pages if isinstance(pages, list) else []:
        headers = page.get("headers") if isinstance(page, dict) else None
        if not isinstance(headers, dict):
            continue
        edge = edge_of(headers)
        if edge is not None:
            stack.add(edge[0], edge[1], HEADERS_HOW)
        server = str(headers.get("server") or "").strip()
        if server and server.lower() not in EDGE_SERVERS:
            stack.add("Web server", server, HEADERS_HOW)
        powered = str(headers.get("x-powered-by") or "").strip()
        if powered:
            stack.add("Runs on", powered, HEADERS_HOW)
        return  # the first page that answered speaks for the host


def _from_firewall(stack: Stack, data: dict[str, Any]) -> None:
    evidence = data.get("evidence")
    name = str(evidence.get("firewall") or "").strip() if isinstance(evidence, dict) else ""
    if data.get("detected") and name and name.lower() not in ("generic", "none"):
        stack.add("Web firewall", name, "The firewall check")


def _from_mobile(stack: Stack, data: dict[str, Any]) -> None:
    """The mobile frameworks the code scan found in the repo (worker.jobs.code_mobile)."""
    found = data.get("mobile")
    for item in found if isinstance(found, list) else []:
        name = str(item.get("framework") or "") if isinstance(item, dict) else ""
        if name:
            label = {"iOS": "iOS (native)", "Android": "Android (native)"}.get(name, name)
            path = str(item.get("path") or ".")
            stack.add(MOBILE, label, "Repo scan" if path == "." else f"Repo scan, in {path}")


def _mail_name(record: str) -> str:
    host = record.split()[-1].rstrip(".").lower() if record.split() else ""
    for end, name in MAIL_HOSTS.items():
        if host == end or host.endswith(f".{end}"):
            return name
    return host


def _from_mail(stack: Stack, data: dict[str, Any]) -> None:
    records = data.get("mx")
    for record in records if isinstance(records, list) else []:
        name = _mail_name(str(record))
        if name:
            stack.add("Email", name, "DNS records")


def _from_scripts(stack: Stack, data: dict[str, Any]) -> None:
    pages = data.get("pages")
    for page in pages if isinstance(pages, list) else []:
        for flow in page.get("data_flow") or [] if isinstance(page, dict) else []:
            company = str(flow.get("company") or flow.get("owner") or "")
            if company and (flow.get("category") == "payments" or company in PAYMENT_COMPANIES):
                stack.add("Payments", company, "Page scripts")


def build(
    packages: Iterable[tuple[str, str, str, str]], results: dict[str, dict[str, Any]]
) -> list[dict[str, str]]:
    stack = Stack()
    _from_packages(stack, packages)
    _from_mobile(stack, results.get("code_scan", {}))
    _from_bundle(stack, results.get("re_static", {}))
    _from_headers(stack, results.get("headers", {}))
    _from_firewall(stack, results.get("waf_present", {}))
    certificate = results.get("tls", {}).get("certificate")
    if isinstance(certificate, dict) and certificate.get("issuer"):
        stack.add("SSL certificates", str(certificate["issuer"]), "Certificate")
    _from_mail(stack, results.get("email_dns", {}))
    _from_scripts(stack, results.get("page_visit", {}))
    return list(stack.rows.values())
