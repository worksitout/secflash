"""NIST SP 800-53 Rev. 5 control labels on SF codes, the CWEs added to codes that had none, and the
names of both (from control_data.json, written by scripts/build_control_labels.py). A code's
controls come from its CWEs through CWE_NIST, unless CODE_NIST names them for that code; a ZAP
repeat (same_as) takes the controls of the code it repeats. Where nothing fits honestly a code has
no control. A label says which control a finding is evidence about; it is not an assessment.
Uses: core.codes.model, control_data.json. Used by: core.codes (with_controls), core.codes.export,
app.services.report_controls, app.schemas.findings, app.mcptools.

NIST SP 800-53 is a work of the US government (public domain; the OSCAL files are also CC0).
CWE is (c) The MITRE Corporation, used under MITRE's terms of use (NOTICE.md has the notice).
"""

import json
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from typing import Any

from core.codes.model import Code

DATA = Path(__file__).with_name("control_data.json")

# The control(s) a CWE is about, read from the CWE's own description and the control's text.
# A CWE missing here gives no control (a code can still name its own in CODE_NIST).
CWE_NIST: dict[int, tuple[str, ...]] = {
    # Input handled as code, query or path: Information Input Validation.
    20: ("SI-10",),
    22: ("SI-10",),
    78: ("SI-10",),
    # Cross-site scripting: input checks and escaping on the way out (Information Output Filtering).
    79: ("SI-10", "SI-15"),
    89: ("SI-10",),
    94: ("SI-10",),
    95: ("SI-10",),
    97: ("SI-10",),
    98: ("SI-10",),
    113: ("SI-10",),
    # A fixed-size buffer overrun: input length checks, and Memory Protection.
    120: ("SI-10", "SI-16"),
    434: ("SI-10",),
    472: ("SI-10",),
    502: ("SI-10",),
    601: ("SI-10",),
    611: ("SI-10",),
    918: ("SI-10",),
    943: ("SI-10",),
    1336: ("SI-10",),
    # Who may read or do what: Access Enforcement.
    201: ("AC-3",),
    284: ("AC-3",),
    602: ("AC-3",),
    639: ("AC-3",),
    732: ("AC-3",),
    862: ("AC-3",),
    863: ("AC-3",),
    926: ("AC-3",),
    939: ("AC-3",),
    915: ("AC-3", "SI-10"),
    # A sensitive action with no login: Access Enforcement, and authenticating the app's users.
    306: ("AC-3", "IA-8"),
    287: ("IA-8",),
    # More rights than needed: Least Privilege.
    250: ("AC-6",),
    269: ("AC-6",),
    # Data leaving for other sites (CORS, addresses sent on): Information Flow Enforcement.
    598: ("AC-4",),
    942: ("AC-4",),
    # Files and text served to everyone that should not be public: Publicly Accessible Content.
    497: ("AC-22",),
    527: ("AC-22",),
    530: ("AC-22",),
    538: ("AC-22",),
    540: ("AC-22",),
    615: ("AC-22",),
    # A folder listing is both: content made public, and a server function nobody needs.
    548: ("AC-22", "CM-7"),
    # Debug code and dangerous methods left on: Least Functionality.
    489: ("CM-7",),
    749: ("CM-7",),
    1188: ("CM-6",),
    204: ("IA-6",),
    209: ("SI-11",),
    # Login attempts: Unsuccessful Logon Attempts.
    307: ("AC-7",),
    308: ("IA-2(1)", "IA-2(2)"),
    # Passwords and keys: Authenticator Management (and no keys written into code or files).
    258: ("IA-5",),
    259: ("IA-5", "IA-5(7)"),
    798: ("IA-5", "IA-5(7)"),
    522: ("IA-5",),
    521: ("IA-5(1)",),
    1392: ("IA-5",),
    295: ("SC-8", "IA-5(2)"),
    # Traffic in the clear and its protection.
    319: ("SC-8", "SC-8(1)"),
    523: ("SC-8", "SC-8(1)"),
    326: ("SC-8(1)", "SC-13"),
    327: ("SC-13",),
    338: ("SC-13",),
    321: ("SC-12",),
    # Data at rest.
    312: ("SC-28", "SC-28(1)"),
    922: ("SC-28",),
    # Sessions: cookies, cross-site requests, sign-in token signatures.
    352: ("SC-23",),
    347: ("SC-23",),
    1004: ("SC-23",),
    1275: ("SC-23",),
    614: ("SC-8", "SC-23"),
    # Open to the whole internet: Boundary Protection.
    668: ("SC-7",),
    1327: ("SC-7",),
    # No limit on how fast or how much: Denial-of-Service Protection.
    770: ("SC-5",),
    799: ("SC-5",),
    # Integrity of code and files.
    353: ("SI-7",),
    494: ("SI-7",),
    # Known holes left unpatched: Flaw Remediation; parts nobody supports any more.
    1395: ("SI-2",),
    1104: ("SA-22",),
    506: ("SI-3", "SR-3"),
    829: ("SR-3",),
}

# Codes whose controls are named here instead of read from their CWEs; () means none on purpose.
CODE_NIST: dict[str, tuple[str, ...]] = {
    # --- Security headers and TLS ---
    # A content security policy decides which scripts (mobile code) a page may run.
    "SF-SEC-103": ("SC-18",),
    "SF-SEC-104": ("SC-18",),
    "SF-SEC-106": ("SC-18",),
    # Permissions-Policy switches off browser features the site doesn't use.
    "SF-SEC-109": ("CM-7",),
    "SF-SEC-107": ("AC-4",),
    # Version numbers in banners and tags: a hardening setting (Configuration Settings).
    "SF-SEC-108": ("CM-6",),
    "SF-SEC-625": ("CM-6",),
    "SF-SEC-626": ("CM-6",),
    "SF-EXP-403": ("CM-6",),
    # The site's own certificate: Public Key Infrastructure Certificates.
    "SF-SEC-204": ("SC-17",),
    "SF-SEC-205": ("SC-17",),
    "SF-SEC-302": ("SC-7", "CM-7"),
    "SF-SEC-301": ("SC-7",),
    "SF-SEC-310": ("SC-7",),
    # --- Scripts, privacy and consent ---
    "SF-SEC-401": ("SC-18",),
    "SF-SEC-402": ("SC-18",),
    "SF-SEC-631": ("SC-18",),
    "SF-SEC-502": ("PT-4",),
    "SF-SEC-506": ("PT-4",),
    "SF-SEC-507": ("PT-4",),
    "SF-SEC-504": ("PT-2",),
    "SF-SEC-505": ("PT-3",),
    "SF-SEC-905": ("PT-4",),
    "SF-SEC-903": ("PT-5",),
    "SF-EXP-623": ("PT-5",),
    # --- ZAP rules ---
    "SF-SEC-654": ("SC-23",),
    "SF-SEC-656": ("AC-4",),
    "SF-SEC-658": ("CM-7",),
    "SF-SEC-681": ("SI-10",),
    # Status, info and actuator pages: content made public and a feature to switch off.
    "SF-SEC-651": ("CM-7", "AC-22"),
    "SF-EXP-210": ("CM-7", "AC-22"),
    "SF-EXP-211": ("CM-7", "AC-22"),
    "SF-EXP-203": ("CM-7",),
    # --- Code ---
    "SF-SEC-714": ("CM-10",),
    "SF-SEC-715": ("CM-10",),
    "SF-SEC-724": ("IA-5", "IA-5(7)"),
    "SF-SEC-790": ("SC-4",),
    "SF-SEC-726": ("IA-9",),
    "SF-SEC-734": ("SI-7", "SI-7(15)"),
    "SF-SEC-751": ("AC-3", "AC-6"),
    "SF-SEC-719": ("SR-3",),
    "SF-SEC-806": ("SR-3",),
    "SF-SEC-807": ("SI-7",),
    "SF-SEC-743": (),
    # --- Exposure ---
    "SF-EXP-107": ("SC-12", "AC-3"),
    "SF-EXP-504": ("AC-3",),
    "SF-EXP-602": ("SI-7(15)",),
    "SF-EXP-603": (),
    "SF-EXP-613": (),
    # --- Email and domain ---
    "SF-EML-111": ("SC-8", "SC-8(1)"),
    "SF-EML-112": ("SC-8", "SC-8(1)"),
    "SF-EML-113": ("SC-8", "SC-8(1)"),
    "SF-EML-203": ("SC-17",),
    "SF-EML-204": ("SC-20",),
    # --- Speed: the load test measures capacity under a flood ---
    "SF-SPD-502": ("SC-5(2)",),
    # --- Hosting accounts ---
    "SF-CLD-051": ("AC-3",),
    "SF-CLD-053": ("AC-14",),
    "SF-CLD-103": ("SC-7",),
    "SF-CLD-104": ("CP-9",),
    "SF-CLD-105": ("CP-9",),
    "SF-CLD-106": ("CP-9",),
    "SF-CLD-205": ("CP-9",),
    "SF-CLD-206": ("CP-9",),
    "SF-CLD-525": ("CP-9",),
    "SF-CLD-209": ("SI-2(5)",),
    "SF-CLD-304": ("SC-7",),
    "SF-CLD-305": ("SC-7",),
    "SF-CLD-306": ("SC-7",),
    "SF-CLD-308": ("SC-7",),
    "SF-CLD-310": ("SC-7",),
    "SF-CLD-407": ("SC-7",),
    "SF-CLD-309": ("SC-20",),
    "SF-CLD-314": ("IA-5",),
    "SF-CLD-401": ("AC-3",),
    "SF-CLD-408": ("AC-3",),
    "SF-CLD-402": ("CM-5",),
    "SF-CLD-601": ("CM-5",),
    "SF-CLD-505": ("AC-3",),
    "SF-CLD-509": ("AC-3", "AC-6"),
    "SF-CLD-510": ("AC-3", "AC-6"),
    "SF-CLD-522": ("AC-3",),
    "SF-CLD-524": ("IA-8",),
    "SF-CLD-602": ("RA-5",),
    "SF-CLD-603": ("SI-2",),
    "SF-CLD-606": ("SA-11(1)",),
    "SF-CLD-701": ("CM-8",),
    "SF-CLD-804": ("SC-7",),
    "SF-CLD-805": ("AC-3", "IA-9"),
    "SF-CLD-901": ("SR-3",),
    "SF-CLD-910": ("SR-3",),
    "SF-CLD-909": ("SC-6",),
    # --- Servers ---
    "SF-SRV-105": ("SC-7",),
    "SF-SRV-201": ("AC-7", "IA-2"),
    "SF-SRV-208": ("AC-2(4)",),
    "SF-SRV-407": ("SC-39",),
    "SF-SRV-408": ("SC-39",),
    "SF-SRV-410": ("SC-6",),
    "SF-SRV-702": ("CM-6",),
    # --- Threats: advisories received about what you run ---
    "SF-THR-301": ("SI-5",),
    "SF-THR-401": ("SI-5",),
    # --- Detections: what the watch on a server or site saw ---
    # Accounts and keys created or changed: Automated Audit Actions on accounts.
    "SF-DET-101": ("AC-2(4)",),
    "SF-DET-102": ("AC-2(4)",),
    "SF-DET-103": ("AC-2(4)",),
    "SF-DET-104": ("AC-2(4)",),
    "SF-DET-105": ("AC-2(4)",),
    # Login, start-up and preload files changed: integrity of software and information.
    "SF-DET-106": ("SI-7",),
    "SF-DET-107": ("SI-7",),
    "SF-DET-201": ("SI-7",),
    "SF-DET-202": ("SI-7",),
    "SF-DET-203": ("SI-7",),
    "SF-DET-204": ("SI-7",),
    "SF-DET-301": ("SI-4",),
    "SF-DET-401": ("SI-4",),
    "SF-DET-402": ("SI-4",),
    "SF-DET-405": ("SI-4",),
    # Logins from an address never seen: Account Monitoring for Atypical Usage.
    "SF-DET-403": ("AC-2(12)",),
    "SF-DET-404": ("AC-2(12)",),
    "SF-DET-407": ("AC-2(12)",),
    "SF-DET-406": ("AU-9",),
    "SF-DET-501": ("SI-4",),
    "SF-DET-502": ("SI-4(4)",),
    "SF-DET-503": ("SI-4(4)",),
    "SF-DET-504": ("SI-4(4)",),
    # A watched page changed in a way an attacker's change would look: information integrity.
    "SF-DET-601": ("SI-7",),
    "SF-DET-602": ("SI-7",),
    "SF-DET-603": ("SI-7",),
    "SF-DET-604": ("SI-7",),
    "SF-DET-605": ("SI-7",),
    "SF-DET-606": ("SI-7",),
    "SF-DET-607": ("SI-7",),
    "SF-DET-608": ("SI-7",),
    "SF-DET-609": ("SI-7",),
    "SF-DET-610": ("SI-4",),
}

# CWEs for codes that had none, where one clearly fits (a code with a CWE has an OWASP category,
# tests/test_codes.py). The codes' own `cwe` stays the first place to look.
CWE_ADDED: dict[str, tuple[int, ...]] = {
    "SF-SEC-102": (319,),
    "SF-SEC-302": (1327,),
    "SF-SEC-617": (538,),
    "SF-EXP-307": (538,),
    "SF-SEC-637": (209,),
    "SF-SEC-648": (523,),
    "SF-SEC-649": (538,),
    "SF-SEC-650": (538,),
    "SF-SEC-651": (497,),
    "SF-SEC-654": (598,),
    "SF-EXP-210": (497,),
    "SF-EXP-211": (497,),
    "SF-EXP-305": (798,),
    "SF-EXP-403": (497,),
    "SF-EXP-404": (497,),
    "SF-EXP-407": (642,),
    "SF-EXP-411": (530,),
    "SF-EXP-414": (538,),
    "SF-CLD-312": (732,),
    "SF-CLD-526": (732,),
    "SF-CLD-515": (548,),
    "SF-CLD-506": (863,),
    "SF-CLD-508": (862,),
    "SF-CLD-509": (732,),
    "SF-CLD-510": (732,),
    "SF-CLD-513": (862,),
    "SF-CLD-514": (862,),
}


@dataclass(frozen=True)
class Control:
    id: str  # "SC-8(1)", the way NIST writes it
    name: str  # "Cryptographic Protection"
    family: str  # "System and Communications Protection"


@dataclass(frozen=True)
class Weakness:
    id: int  # 319
    name: str  # "Cleartext Transmission of Sensitive Information"
    # MITRE's mapping usage: Allowed, Allowed-with-Review, Discouraged or Prohibited.
    usage: str

    @property
    def url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.id}.html"


@cache
def _data() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(DATA.read_text(encoding="utf-8"))
    return data


def nist_title() -> str:
    return str(_data()["nist"]["title"])


def nist_version() -> str:
    return str(_data()["nist"]["version"])


def cwe_title() -> str:
    return str(_data()["cwe"]["title"])


def cwe_version() -> str:
    return str(_data()["cwe"]["version"])


def control(cid: str) -> Control | None:
    nist = _data()["nist"]
    name = nist["controls"].get(cid)
    if name is None:
        return None
    return Control(cid, str(name), str(nist["families"].get(cid.split("-")[0], "")))


def weakness(n: int) -> Weakness | None:
    e = _data()["cwe"]["entries"].get(str(n))
    return Weakness(n, str(e[0]), str(e[2])) if e else None


def control_sort_key(cid: str) -> tuple[str, int, int]:
    """AC-2 before AC-2(4) before AC-3 before AC-22."""
    fam, _, rest = cid.partition("-")
    base, _, enh = rest.partition("(")
    return fam, int(base), int(enh.rstrip(")") or 0)


def _from_cwe(cwe: tuple[int, ...]) -> tuple[str, ...]:
    out: list[str] = []
    for n in cwe:
        for cid in CWE_NIST.get(n, ()):
            if cid not in out:
                out.append(cid)
    return tuple(out)


def with_controls(codes: tuple[Code, ...]) -> tuple[Code, ...]:
    """The codes with their added CWEs and their NIST controls filled in."""
    widened = tuple(
        replace(c, cwe=c.cwe or CWE_ADDED[c.code]) if c.code in CWE_ADDED else c for c in codes
    )
    by_code = {c.code: c for c in widened}

    def nist_of(c: Code) -> tuple[str, ...]:
        if c.code in CODE_NIST:
            return CODE_NIST[c.code]
        target = by_code.get(c.same_as) if c.same_as else None
        if target is not None:
            return nist_of(target)
        return _from_cwe(c.cwe)

    return tuple(replace(c, nist=nist_of(c)) for c in widened)
