"""Which CVEs have a ready-made attack tool: Metasploit's module list (BSD-3-Clause), read from its
metadata file `db/modules_metadata_base.json`. Only CVE ids and module names are kept, in the data
folder (worker.maintenance refreshes the file weekly). No module is ever downloaded, shipped or run.
Uses: core.config. Used by: worker.maintenance, worker.jobs.security.exploit_data.
"""

import json
import re
from collections.abc import Iterable
from pathlib import Path

from core.config import get_settings

URL = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/"
    "modules_metadata_base.json"
)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Modules that use a hole: exploits, and auxiliary ones that take over or read out a system.
# Scanners that only check for a hole are left out.
KINDS = ("exploit/", "auxiliary/admin/", "auxiliary/gather/")
NAMES_PER_CVE = 3
MIN_MODULES = 1000  # the real file lists about 7,000; far fewer is a cut-off download


def path() -> Path:
    return Path(get_settings().data_dir) / "exploit-data" / "metasploit.json"


def reduce(raw: bytes) -> bytes:
    """The metadata file cut down to {"modules": count, "cves": {cve: [module names]}}. Raises
    ValueError for anything that isn't the metadata file."""
    doc = json.loads(raw)
    if not isinstance(doc, dict) or len(doc) < MIN_MODULES:
        raise ValueError("not Metasploit's module metadata")
    cves: dict[str, set[str]] = {}
    for entry in doc.values():
        if not isinstance(entry, dict):
            raise ValueError("not Metasploit's module metadata")
        name = str(entry.get("fullname") or "")
        if not name.startswith(KINDS):
            continue
        for ref in entry.get("references") or []:
            if isinstance(ref, str) and CVE_RE.match(ref):
                cves.setdefault(ref, set()).add(name)
    out = {
        "modules": len(doc),
        "cves": {c: sorted(names)[:NAMES_PER_CVE] for c, names in sorted(cves.items())},
    }
    return json.dumps(out, separators=(",", ":")).encode()


def check(data: bytes) -> None:
    """Raises ValueError unless data is a file reduce() wrote."""
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("cves"), dict):
        raise ValueError("not a reduced module list")


def modules(cves: Iterable[str]) -> dict[str, list[str]]:
    """Module names per CVE, for the CVEs asked for that have one. Empty without the file."""
    want = set(cves)
    if not want:
        return {}
    try:
        doc = json.loads(path().read_text(encoding="utf-8"))
        listed = doc["cves"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    return {c: [str(m) for m in listed[c]] for c in want if c in listed}
