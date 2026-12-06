"""Whether an address belongs to a CDN, a web firewall service (WAF) or a cloud, from cdncheck's
address ranges (ProjectDiscovery, MIT), shipped in worker/data/cdncheck/ranges.json (built by
scripts/build_label_data.py). Read here in Python; no Go binary and no lookup leaves the box.
Uses: worker/data/cdncheck/ranges.json. Used by: worker.jobs.surface_names,
worker.jobs.surface_origin.
"""

import bisect
import ipaddress
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "cdncheck" / "ranges.json"
KINDS = ("waf", "cdn", "cloud")  # the order an address is looked up in: a firewall first
CDN_OR_WAF = ("waf", "cdn")
NAMES = {
    "akamai": "Akamai",
    "aliyun": "Alibaba Cloud",
    "arvancloud": "ArvanCloud",
    "aws": "Amazon Web Services",
    "azure": "Microsoft Azure",
    "baidu": "Baidu Cloud",
    "cloudflare": "Cloudflare",
    "cloudfront": "Amazon CloudFront",
    "f5": "F5",
    "fastly": "Fastly",
    "gcore": "Gcore",
    "google": "Google",
    "huawei": "Huawei Cloud",
    "incapsula": "Imperva",
    "office365": "Microsoft 365",
    "oracle": "Oracle Cloud",
    "tencent": "Tencent Cloud",
    "zscaler": "Zscaler",
}
LOOK_BACK = 8  # ranges of other providers of one kind can overlap: check a few before the hit


@dataclass(frozen=True)
class Owner:
    kind: str  # waf, cdn or cloud
    provider: str  # cdncheck's key, "cloudflare"
    name: str  # for people, "Cloudflare"


Table = tuple[list[int], list[tuple[int, int, str]]]  # starts, (start, end, provider)


@lru_cache
def _tables() -> dict[tuple[str, int], Table]:
    """Per (kind, IP version): the ranges sorted by start, as integers."""
    try:
        doc = json.loads(DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[tuple[str, int], list[tuple[int, int, str]]] = {}
    for kind in KINDS:
        for provider, cidrs in (doc.get(kind) or {}).items():
            for cidr in cidrs:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                row = (int(net.network_address), int(net.broadcast_address), provider)
                out.setdefault((kind, net.version), []).append(row)
    tables: dict[tuple[str, int], Table] = {}
    for key, rows in out.items():
        rows.sort()
        tables[key] = ([r[0] for r in rows], rows)
    return tables


def owner_of(address: str) -> Owner | None:
    """Who runs the network an address is in: a firewall service, a CDN or a cloud (the first
    that matches, in that order), or None when the ranges don't list it."""
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return None
    n = int(ip)
    tables = _tables()
    for kind in KINDS:
        table = tables.get((kind, ip.version))
        if not table:
            continue
        starts, rows = table
        i = bisect.bisect_right(starts, n) - 1
        for start, end, provider in reversed(rows[max(0, i - LOOK_BACK) : i + 1]):
            if start <= n <= end:
                return Owner(kind, provider, NAMES.get(provider, provider.capitalize()))
    return None


def behind_cdn(addresses: list[str]) -> Owner | None:
    """The CDN or firewall service in front, when every address is one of its own."""
    owners = [owner_of(a) for a in addresses]
    if not owners or any(o is None or o.kind not in CDN_OR_WAF for o in owners):
        return None
    return owners[0]
