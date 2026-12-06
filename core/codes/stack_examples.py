"""Fix examples written once per stack (nginx, Caddy, Apache, vercel.json, Netlify _headers,
Cloudflare, Next.js, Express) for presets that set a response header, the snippets and lines
several presets share, and builders for reference links. Syntax checked against each vendor's docs
(2026-10). Uses: core.codes.model. Used by: core.codes.headers, core.codes.security,
core.codes.site_pages, core.codes.repo_code, core.codes.zap_text, core.codes.zap_passive_text.
"""

from core.codes.model import Snippet

MDN_HEADERS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/"
OWASP_CS = "https://cheatsheetseries.owasp.org/cheatsheets/"

SLOW_SERVER = (
    "Timing-based tests can fire when the server is slow or busy; replay the request from the "
    "evidence on a quiet staging copy before you trust it."
)
BLOCK_DOTFILES = (
    Snippet("nginx", "location ~ /\\.(?!well-known) {\n  deny all;\n}"),
    Snippet("Apache", 'RedirectMatch 404 "/\\.(?!well-known)"'),
    Snippet(
        "Caddy", "example.com {\n  @hidden path */.env* */.git/* */.svn/*\n  respond @hidden 404\n}"
    ),
)
NO_STORE = (
    Snippet("nginx", 'location /account/ {\n  add_header Cache-Control "no-store" always;\n}'),
    Snippet("Express", 'res.set("Cache-Control", "no-store")'),
    Snippet(
        "Next.js",
        "// next.config.js\nmodule.exports = {\n  async headers() {\n    return [\n"
        '      {\n        source: "/account/:path*",\n'
        '        headers: [{ key: "Cache-Control", value: "no-store" }],\n      },\n'
        "    ]\n  },\n}",
    ),
)


def mdn_header(name: str) -> tuple[str, str]:
    return (f"MDN: {name}", MDN_HEADERS + name)


def owasp_cs(name: str) -> tuple[str, str]:
    """An OWASP cheat sheet by its file name without the suffix, e.g. "HTTP_Headers"."""
    label = name.replace("_", " ").replace(" Cheat Sheet", "")
    return (f"OWASP: {label} cheat sheet", f"{OWASP_CS}{name}_Cheat_Sheet.html")


def zap_alert(rule: int | str) -> tuple[str, str]:
    return (f"ZAP alert {rule}", f"https://www.zaproxy.org/docs/alerts/{rule}/")


def rfc(number: int, title: str) -> tuple[str, str]:
    return (f"RFC {number}: {title}", f"https://www.rfc-editor.org/rfc/rfc{number}")


def header_examples(name: str, value: str, express: str = "") -> tuple[Snippet, ...]:
    """One response header set on every path, written for each common stack. `express` is the
    Express line (usually a helmet option); without it the example sets the header by hand."""
    express = express or (
        f'app.use((req, res, next) => {{\n  res.setHeader("{name}", "{value}")\n  next()\n}})'
    )
    return (
        Snippet("nginx", f'add_header {name} "{value}" always;'),
        Snippet("Caddy", f'example.com {{\n  header {name} "{value}"\n}}'),
        Snippet("Apache", f'Header always set {name} "{value}"'),
        Snippet(
            "vercel.json",
            '{\n  "headers": [\n    {\n      "source": "/(.*)",\n      "headers": [\n'
            f'        {{ "key": "{name}", "value": "{value}" }}\n'
            "      ]\n    }\n  ]\n}",
        ),
        Snippet("Netlify _headers", f"/*\n  {name}: {value}"),
        Snippet(
            "Cloudflare",
            "Rules > Overview > Create rule > Response Header Transform Rule\n"
            "Apply to: All incoming requests\n"
            f"Set static: {name} = {value}\n"
            "(Cloudflare Pages: a _headers file, written as for Netlify)",
        ),
        Snippet(
            "Next.js",
            "// next.config.js\nmodule.exports = {\n  async headers() {\n    return [\n"
            '      {\n        source: "/:path*",\n'
            f'        headers: [{{ key: "{name}", value: "{value}" }}],\n'
            "      },\n    ]\n  },\n}",
        ),
        Snippet("Express", express),
    )
