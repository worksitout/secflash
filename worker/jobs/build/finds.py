"""What the readable tree of a mobile build gives away: keys (worker.jobs.build.keys), addresses
of a development machine or a staging server, plain http addresses, source maps, and the
Supabase or Firebase backend the app talks to. Backends are only listed in the result, so the
owner can add one as the app's backend; nothing here connects to any address.

Of an address only the scheme, host and port are kept, never a path or a query, which can
carry a token.

Uses: worker.jobs.build (keys, readable, manifest.finding), worker.jobs.secret_tool (the key
scanner's name), core.findings.
Used by: worker.jobs.build.run.
"""

import ipaddress
import re
from dataclasses import dataclass, field

from core.findings import FindingIn, Severity
from worker.jobs import secret_tool
from worker.jobs.build import keys
from worker.jobs.build.manifest import LOCAL_HOSTS, finding
from worker.jobs.build.readable import Readable

PIECE = 2 * 1024 * 1024  # text is read in pieces of about this size, cut at a line end
MAX_LISTED = 20
URL = re.compile(
    r"\b(https?)://([A-Za-z0-9](?:[A-Za-z0-9.\-]{0,252}[A-Za-z0-9])?)(:\d{2,5})?", re.I
)
SUPABASE = re.compile(r"^[a-z0-9]{20}\.supabase\.(co|in)$")
FIREBASE = (".firebaseio.com", ".firebasedatabase.app", ".firebaseapp.com", ".appspot.com",
            ".firebasestorage.app")  # fmt: skip
TUNNELS = (".ngrok.io", ".ngrok-free.app", ".ngrok.app", ".trycloudflare.com", ".loca.lt")
DEV_ENDINGS = (".local", ".localhost", ".test", ".internal", ".lan", *TUNNELS)
STAGING_LABELS = {"staging", "stage", "stg", "dev", "develop", "qa", "uat", "preprod", "sandbox"}
# Hosts every build names without ever calling them as an API: XML namespaces, licence texts,
# documentation links, certificate revocation lists.
NOISE = (
    "w3.org", "android.com", "apache.org", "xmlpull.org", "xml.org", "adobe.com", "sun.com",
    "oracle.com", "purl.org", "microsoft.com", "xmlsoap.org", "slf4j.org", "json-schema.org",
    "example.com", "example.org", "example.net", "google.com", "googleapis.com", "gstatic.com",
    "apple.com", "github.com", "githubusercontent.com", "mozilla.org", "ietf.org", "openssl.org",
    "unicode.org", "iana.org", "opensource.org", "creativecommons.org", "gnu.org", "jquery.com",
    "reactjs.org", "react.dev", "fb.me", "facebook.com", "flutter.dev", "dart.dev", "dartbug.com",
    "goo.gl", "g.co", "youtube.com", "wikipedia.org", "stackoverflow.com", "npmjs.com",
    "nodejs.org", "whatwg.org", "ecma-international.org", "tc39.es", "sentry.io", "digicert.com",
    "letsencrypt.org", "lencr.org", "globalsign.com", "verisign.com", "symantec.com",
    "thawte.com", "geotrust.com", "usertrust.com", "comodoca.com", "sectigo.com", "godaddy.com",
    "entrust.net", "amazontrust.com", "pki.goog", "kotlinlang.org", "jetbrains.com", "bit.ly",
    "expo.dev", "expo.io", "reactnative.dev", "square.github.io", "localhost.run",
)  # fmt: skip


@dataclass
class Finds:
    findings: list[FindingIn] = field(default_factory=list)
    backends: list[dict[str, str]] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    scanners: dict[str, str] = field(default_factory=dict)
    # check_id prefixes this look couldn't decide: their open issues stay open.
    unchecked: list[str] = field(default_factory=list)


def _noise(host: str) -> bool:
    return any(host == n or host.endswith("." + n) for n in NOISE) or host.startswith(
        ("schemas.", "ns.", "xmlns.", "ocsp.", "crl.")
    )


def _private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def kind_of(scheme: str, host: str) -> str:
    """ "supabase", "firebase", "dev", "http" (plain http to a named host) or ""."""
    if SUPABASE.match(host):
        return "supabase"
    if host.endswith(FIREBASE) and host.count(".") >= 2:
        return "firebase"
    if host in LOCAL_HOSTS or _private(host) or host.endswith(DEV_ENDINGS):
        return "dev"
    if _noise(host) or "." not in host or host.endswith(".onion"):
        return ""
    if STAGING_LABELS & set(re.split(r"[.\-]", host)[:-1]):
        return "dev"
    return "http" if scheme == "http" else ""


def scan(tree: Readable) -> Finds:
    out = Finds()
    seen: dict[str, dict[str, str]] = {"supabase": {}, "firebase": {}, "dev": {}, "http": {}}
    for rel in sorted(tree.files):
        origin = tree.origin(rel)
        for text in keys.pieces(tree.root / rel, PIECE):
            for m in URL.finditer(text):
                scheme, host = m.group(1).lower(), m.group(2).lower().rstrip(".")
                kind = kind_of(scheme, host)
                if kind:
                    seen[kind].setdefault(f"{scheme}://{host}{m.group(3) or ''}", origin)
    found = keys.find(tree)
    out.findings += found.findings()
    out.scanners[secret_tool.name()] = found.status
    if not found.complete:
        out.unchecked += ["build.key.", "build.public_key."]
    out.backends = [
        {"kind": kind, "address": address, "seen_in": origin}
        for kind in ("supabase", "firebase")
        for address, origin in sorted(seen[kind].items())
    ][:MAX_LISTED]
    out.findings += _addresses(seen)
    out.findings += source_maps(tree)
    out.stats = {
        "files_read": len(tree.files),
        "keys": len(found.hits),
        "backends": len(out.backends),
        "dev_addresses": len(seen["dev"]),
        "http_addresses": len(seen["http"]),
    }
    return out


def _addresses(seen: dict[str, dict[str, str]]) -> list[FindingIn]:
    out = []
    if seen["dev"]:
        hosts = sorted(seen["dev"])
        out.append(
            finding(
                "build.dev_address",
                Severity.info,
                f"The build names {_count(len(hosts), 'development or staging address')}",
                "#dev-addresses",
                "It looks like addresses of a developer's computer, a tunnel or a staging "
                f"server were left in the build: {', '.join(hosts[:6])}.",
                "Build the release with the production settings, and keep test addresses in "
                "debug-only config.",
                addresses=hosts[:MAX_LISTED],
                seen_in=sorted(set(seen["dev"].values()))[:MAX_LISTED],
            )
        )
    if seen["http"]:
        hosts = sorted(seen["http"])
        out.append(
            finding(
                "build.http_address",
                Severity.info,
                f"The build names {_count(len(hosts), 'plain http address')}",
                "#http-addresses",
                f"These addresses start with http://, not https://: {', '.join(hosts[:6])}. We "
                "can't tell from the build whether the app calls them.",
                "Change each one the app calls to https://.",
                addresses=hosts[:MAX_LISTED],
                seen_in=sorted(set(seen["http"].values()))[:MAX_LISTED],
            )
        )
    return out


def source_maps(tree: Readable) -> list[FindingIn]:
    maps = []
    for rel in sorted(tree.files):
        if not rel.lower().endswith(".map") or tree.is_strings(rel):
            continue
        with (tree.root / rel).open("r", encoding="utf-8", errors="replace") as f:
            head = f.read(4096)
        if '"mappings"' in head or '"sources"' in head:
            maps.append(tree.origin(rel))
    if not maps:
        return []
    return [
        finding(
            "build.source_map",
            Severity.medium,
            f"The build ships {_count(len(maps), 'source map')}",
            "#source-maps",
            f"Source maps are in the build: {', '.join(maps[:5])}. With one, the app's "
            "JavaScript reads as the code you wrote, names and comments included.",
            "Leave source maps out of the release build; upload them to your error tracker "
            "instead.",
            files=maps[:MAX_LISTED],
        )
    ]


def _count(n: int, one: str) -> str:
    return f"{n} {one}" + ("" if n == 1 else "es" if one.endswith("s") else "s")
