"""Find your apps: what a hosting account holds that could be an app or a server in SecFlash. A
provider lists each as an entry (kind, name, address) in its check's data; nothing is added or
scanned from here. Also the finding for an app address in an account that no app in SecFlash
covers, and what "covers" means: the same host, with or without www. Pure: no network, no
database.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud (the providers, run),
app.services.cloud_found.
"""

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding

APP = "app"
SERVER = "server"
MAX_FOUND = 200
HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

Entry = dict[str, str]


def host_of(address: Any) -> str:
    """The host of an address or bare name, lower case; empty when it isn't a plain public name
    (a wildcard, an IP, nothing at all)."""
    text = str(address or "").strip().lower()
    host = (urlsplit(text if "://" in text else f"//{text}").hostname or "").rstrip(".")
    return host if HOST.match(host) else ""


def app(name: Any, address: Any) -> Entry | None:
    host = host_of(address)
    return {"kind": APP, "name": str(name or host), "address": f"https://{host}"} if host else None


def server(name: Any, ip: Any) -> Entry | None:
    return {"kind": SERVER, "name": str(name or ip), "address": str(ip)} if ip else None


def listed(entries: Iterable[Entry | None]) -> list[Entry]:
    """The entries worth keeping: each address once, in a stable order, up to MAX_FOUND."""
    by_address = {(e["kind"], e["address"]): e for e in entries if e}
    return [by_address[key] for key in sorted(by_address)][:MAX_FOUND]


def covered(host: str, known: set[str]) -> bool:
    """Whether an app in SecFlash already has this host, counting www.example.com and
    example.com as one."""
    bare = host.removeprefix("www.")
    return bool({host, bare, f"www.{bare}"} & known)


def not_in_secflash(provider: str, entries: Iterable[Entry], known: set[str]) -> list[FindingIn]:
    """One finding per app address in the account that no app covers. Servers aren't flagged:
    one added by its name can't be matched to an address from here."""
    out: list[FindingIn] = []
    for entry in entries:
        host = host_of(entry.get("address"))
        if entry.get("kind") != APP or not host or covered(host, known):
            continue
        out.append(
            finding(
                f"cloud.found.not_in_secflash.{provider}.{host}",
                Severity.info,
                f"{host} isn't an app in SecFlash",
                f"{provider}:{entry.get('name')}",
                "It's in this account, but nothing here checks it, so a problem on it would "
                "go unnoticed.",
                "Add it under Find your apps on the Cloud page, or mark it as expected if it "
                "doesn't need checking.",
                {"address": entry.get("address")},
            )
        )
    return out
