"""Backend services the frontend names, probed look-only through the SSRF guard: a Supabase
project (does its REST API let anyone read tables, and are any storage buckets public) and public
object stores (Supabase Storage, Firebase Storage, S3/GCS buckets the page names).

Strictly minimal and read-only: the Supabase host is a different host
than the app, so each client is pinned to exactly the host the page named (guarded_client
only_hosts). We read the PostgREST OpenAPI root once to list tables, then one count-only request
per table (limit=0, never a row), and one bucket-listing request each. Row contents are never
fetched or stored: only table/bucket name, readable/listable yes-no and a row/object count.
Firebase Realtime Database is handled elsewhere as a link only (PR #22), never probed.

Uses: core.targets, core.findings, worker.jobs.security.tokens.
Used by: worker.jobs.re_exposure.probe.
"""

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, guarded_client
from worker.jobs.security.tokens import jwt_verdict

MAX_TABLES = 30
MAX_BUCKETS = 20
MAX_OBJECT_STORES = 10
TIMEOUT = 12.0
_KEY_COUNT = re.compile(r"<KeyCount>(\d+)</KeyCount>")

# A JWT in frontend code, to pick out the Supabase anon / service_role keys by their payload.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+")
# A Supabase project URL: the hosted *.supabase.co form, or a URL assigned to a supabase-named
# variable (self-hosted Supabase uses its own domain; vibe-coded apps ship both forms).
_SUPABASE_HOST = re.compile(r"https?://[a-z0-9-]+\.supabase\.(?:co|in|net)\b", re.I)
_SUPABASE_VAR = re.compile(
    r"""(?ix) (?:supabase[_-]?url|vite_supabase_url|next_public_supabase_url) \s* [:=] \s*
        ['"`] ( https?://[^'"`\s]+ ) ['"`]"""
)
# Object stores named in the frontend. Each becomes one listing request (no object downloads).
_S3_VHOST = re.compile(r"https?://([a-z0-9.\-]+)\.s3[.-][a-z0-9.\-]*amazonaws\.com", re.I)
_S3_PATH = re.compile(r"https?://s3[.-][a-z0-9.\-]*amazonaws\.com/([a-z0-9.\-]+)", re.I)
_GCS_PATH = re.compile(r"https?://storage\.googleapis\.com/([a-z0-9._\-]+)", re.I)
_GCS_VHOST = re.compile(r"https?://([a-z0-9._\-]+)\.storage\.googleapis\.com", re.I)
_FIREBASE_BUCKET = re.compile(
    r"""(?ix) (?: storagebucket \s* [:=] \s* ['"`] | firebasestorage\.app[^'"`]*b/ | /v0/b/ )
        ( [a-z0-9._-]+ \. (?: appspot\.com | firebasestorage\.app ) )"""
)

# Table names that make anonymous read a critical data breach, matched as a substring of the
# normalised name (so "user_profiles" and "StripeCustomers" both hit).
SENSITIVE_TABLE = (
    "user",
    "profile",
    "account",
    "customer",
    "order",
    "payment",
    "transaction",
    "invoice",
    "billing",
    "card",
    "subscription",
    "message",
    "chat",
    "email",
    "contact",
    "lead",
    "credential",
    "token",
    "apikey",
    "secret",
    "session",
    "auth",
    "admin",
    "employee",
    "member",
    "patient",
    "booking",
    "address",
    "document",
)


@dataclass
class Supabase:
    base: str  # project REST base, e.g. https://ref.supabase.co
    host: str
    anon: str  # the anon key (kept in memory only, never saved)
    service_role: bool  # a service_role key was also in the frontend


@dataclass
class ObjectBucket:
    kind: str  # "s3", "gcs" or "firebase"
    host: str
    bucket: str
    listing_url: str


@dataclass
class Targets:
    supabases: list[Supabase] = field(default_factory=list)
    buckets: list[ObjectBucket] = field(default_factory=list)


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def sensitive_name(name: str) -> bool:
    return any(s in _norm(name) for s in SENSITIVE_TABLE)


def find_targets(text: str) -> Targets:
    """What backend services the frontend names. Anon/service_role keys are told apart by decoding
    each JWT's payload (never verified or replayed)."""
    anon: str | None = None
    service_role = False
    for m in _JWT.finditer(text):
        v = jwt_verdict(m.group(0))
        if not v:
            continue
        if v["kind"] == "supabase_anon" and anon is None:
            anon = m.group(0)
        elif v["kind"] == "supabase_service_role":
            service_role = True
    bases: list[str] = []
    for rx in (_SUPABASE_HOST, _SUPABASE_VAR):
        for m in rx.finditer(text):
            base = (m.group(1) if rx is _SUPABASE_VAR else m.group(0)).rstrip("/")
            if base not in bases:
                bases.append(base)
    t = Targets()
    if anon:
        for base in bases[:3]:
            t.supabases.append(
                Supabase(
                    base=base,
                    host=urlsplit(base).hostname or "",
                    anon=anon,
                    service_role=service_role,
                )
            )
    seen: set[tuple[str, str]] = set()

    def add_bucket(kind: str, bucket: str, host: str, listing_url: str) -> None:
        key = (kind, bucket)
        if bucket and key not in seen and len(t.buckets) < MAX_OBJECT_STORES:
            seen.add(key)
            t.buckets.append(ObjectBucket(kind, host, bucket, listing_url))

    for m in _S3_VHOST.finditer(text):
        host = m.group(0).split("//", 1)[1]
        add_bucket("s3", m.group(1), host, f"https://{host}/?list-type=2&max-keys=1")
    for m in _S3_PATH.finditer(text):
        host = m.group(0).split("//", 1)[1].split("/", 1)[0]
        add_bucket("s3", m.group(1), host, f"https://{host}/{m.group(1)}?list-type=2&max-keys=1")
    for m in _GCS_PATH.finditer(text):
        add_bucket(
            "gcs",
            m.group(1),
            "storage.googleapis.com",
            f"https://storage.googleapis.com/{m.group(1)}?list-type=2&max-keys=1",
        )
    for m in _GCS_VHOST.finditer(text):
        host = m.group(0).split("//", 1)[1]
        add_bucket("gcs", m.group(1), host, f"https://{host}/?list-type=2&max-keys=1")
    for m in _FIREBASE_BUCKET.finditer(text):
        b = m.group(1)
        add_bucket(
            "firebase",
            b,
            "firebasestorage.googleapis.com",
            f"https://firebasestorage.googleapis.com/v0/b/{b}/o?maxResults=1",
        )
    return t


def _count_from_range(value: str) -> int | None:
    """PostgREST Content-Range: '0-0/1234' or '*/1234'. The part after '/' is the total."""
    tail = value.rsplit("/", 1)[-1].strip() if value else ""
    return int(tail) if tail.isdigit() else None


def probe_supabase(
    client: httpx.Client, sb: Supabase
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Returns (tables, buckets, reached). tables: name/readable/rows. buckets: name/public.
    One request for the table list, one count-only request per table (cap), one for the buckets."""
    headers = {"apikey": sb.anon}
    auth = {"apikey": sb.anon, "Authorization": f"Bearer {sb.anon}"}
    try:
        root = client.get(f"{sb.base}/rest/v1/", headers={**headers, "Accept": "application/json"})
    except (httpx.HTTPError, TargetBlocked):
        return [], [], False
    names: list[str] = []
    try:
        spec = root.json()
        defs = spec.get("definitions") or spec.get("components", {}).get("schemas") or {}
        names = [n for n in defs if isinstance(n, str) and not n.startswith("rpc/")]
        if not names:
            names = [p.strip("/") for p in (spec.get("paths") or {}) if p.strip("/")]
    except (ValueError, AttributeError):
        names = []
    tables: list[dict[str, Any]] = []
    for name in names[:MAX_TABLES]:
        try:
            r = client.get(
                f"{sb.base}/rest/v1/{name}",
                params={"limit": 0},
                headers={**auth, "Prefer": "count=exact", "Range-Unit": "items", "Range": "0-0"},
            )
        except (httpx.HTTPError, TargetBlocked):
            continue
        readable = r.status_code in (200, 206)
        rows = _count_from_range(r.headers.get("content-range", "")) if readable else None
        tables.append({"name": name[:80], "readable": readable, "rows": rows})
    buckets: list[dict[str, Any]] = []
    try:
        br = client.get(f"{sb.base}/storage/v1/bucket", headers=auth)
        if br.status_code == 200 and isinstance(br.json(), list):
            for b in br.json()[:MAX_BUCKETS]:
                if isinstance(b, dict) and b.get("name"):
                    buckets.append(
                        {
                            "name": str(b["name"])[:80],
                            "public": bool(b.get("public")),
                            "store": "supabase",
                        }
                    )
    except (httpx.HTTPError, TargetBlocked, ValueError):
        pass
    return tables, buckets, True


def list_object_store(client: httpx.Client, b: ObjectBucket) -> dict[str, Any]:
    """One listing request. Returns name/listable/objects/store; object count when the listing
    gives it. No objects are downloaded."""
    out = {"name": b.bucket[:80], "store": b.kind, "listable": False, "objects": None}
    try:
        r = client.get(b.listing_url)
    except (httpx.HTTPError, TargetBlocked):
        return out
    if r.status_code != 200:
        return out
    body = r.text[:200_000]
    if b.kind == "firebase":
        try:
            items = r.json().get("items")
            out["listable"] = isinstance(items, list)
            out["objects"] = len(items) if isinstance(items, list) else None
        except (ValueError, AttributeError):
            pass
        return out
    # S3/GCS XML ListBucketResult. Read with a regex, not an XML parser: the body is untrusted
    # and we only need one integer, so there is no entity expansion to worry about.
    if "ListBucketResult" in body:
        out["listable"] = True
        m = _KEY_COUNT.search(body)
        out["objects"] = int(m.group(1)) if m else None
    return out


def supabase_finding(sb: Supabase, tables: list[dict[str, Any]]) -> FindingIn | None:
    readable = [t for t in tables if t["readable"]]
    if not readable:
        return None
    worst = [t for t in readable if sensitive_name(t["name"]) and (t["rows"] or 0) > 0]
    sev = Severity.critical if worst else Severity.medium
    lead = worst[0] if worst else readable[0]
    rows = lead["rows"]
    where = f" ({rows} rows)" if isinstance(rows, int) else ""
    return FindingIn(
        check_id="re.supabase_readable",
        category=Category.re,
        severity=sev,
        title=f"Supabase tables anyone can read: {lead['name']}{where}"
        + (f" and {len(readable) - 1} more" if len(readable) > 1 else ""),
        location=sb.base,
        summary="The Supabase anon key is in the browser, so anyone can call the REST API with it. "
        "These tables answered a read with no login, which means Row Level Security is off or too "
        "open. Row contents were not read; only names and counts.",
        evidence={
            "host": sb.host,
            "tables": [
                {"name": t["name"], "rows": t["rows"]}
                for t in sorted(readable, key=lambda t: -(t["rows"] or 0))[:MAX_TABLES]
            ],
            "readable_count": len(readable),
            "service_role_in_frontend": sb.service_role,
        },
    )


def buckets_finding(location: str, buckets: list[dict[str, Any]]) -> FindingIn | None:
    """One finding per app for every public or listable storage bucket found."""
    public = [
        b for b in buckets if b.get("public") or b.get("listable") or (b.get("objects") or 0) > 0
    ]
    if not public:
        return None
    listable = [b for b in public if b.get("listable")]
    sev = Severity.critical if listable else Severity.medium
    lead = (listable or public)[0]
    return FindingIn(
        check_id="re.public_buckets",
        category=Category.re,
        severity=sev,
        title=f"Public storage bucket: {lead['name']}"
        + (f" and {len(public) - 1} more" if len(public) > 1 else ""),
        location=location,
        summary="These storage buckets are reachable without login. A listable bucket lets anyone "
        "read the names of every file in it; a public bucket serves its files to anyone with the "
        "link. Only bucket names, the public/listable flag and object counts were read.",
        evidence={
            "buckets": [
                {k: b.get(k) for k in ("name", "store", "public", "listable", "objects")}
                for b in public[:MAX_BUCKETS]
            ]
        },
    )


def run(texts: list[str], app_host: str, allowed_ports: list[int]) -> list[FindingIn]:
    """Find Supabase and storage targets in the frontend and probe them look-only. Each client is
    pinned to the one host the page named (SSRF guard only_hosts)."""
    targets = find_targets("\n".join(texts))
    findings: list[FindingIn] = []
    bucket_rows: list[dict[str, Any]] = []
    location = f"https://{app_host}/"
    for sb in targets.supabases:
        if not sb.host:
            continue
        with guarded_client(allowed_ports, timeout=TIMEOUT, only_hosts={sb.host}) as client:
            tables, sbuckets, reached = probe_supabase(client, sb)
        if not reached:
            continue
        f = supabase_finding(sb, tables)
        if f is not None:
            findings.append(f)
        bucket_rows += sbuckets
    for b in targets.buckets:
        if not b.host:
            continue
        with guarded_client(allowed_ports, timeout=TIMEOUT, only_hosts={b.host}) as client:
            bucket_rows.append(list_object_store(client, b))
    f = buckets_finding(location, bucket_rows)
    if f is not None:
        findings.append(f)
    return findings


def probed_checks(texts: list[str]) -> list[str]:
    """Which of the vendor checks actually had something to look at (so the others aren't closed
    as 'fixed' when the frontend simply names no Supabase or bucket)."""
    t = find_targets("\n".join(texts))
    out = []
    if t.supabases:
        out.append("re.supabase_readable")
    if t.supabases or t.buckets:
        out.append("re.public_buckets")
    return out
