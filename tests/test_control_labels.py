"""Tests for the NIST SP 800-53 and CWE labels on SF codes: every control id and CWE number a code
carries is in the shipped data (core/codes/control_data.json), no table maps to a missing id, no
code uses a CWE MITRE marks as prohibited for mapping, the data file looks like the script writes
it, and the dashboard's catalogue lists the names of every label in use.
Uses: core.codes, core.codes.controls, core.codes.export. Used by: pytest.
"""

import json

from core.codes import CODES, by_code
from core.codes.controls import (
    CODE_NIST,
    CWE_ADDED,
    CWE_NIST,
    DATA,
    control,
    control_sort_key,
    weakness,
)
from core.codes.export import render


def test_every_label_id_exists_in_the_shipped_data() -> None:
    for c in CODES:
        for cid in c.nist:
            assert control(cid) is not None, f"{c.code}: {cid} is not a NIST SP 800-53 control"
        for n in c.cwe:
            assert weakness(n) is not None, f"{c.code}: CWE-{n} is not in the CWE list"
        assert len(set(c.nist)) == len(c.nist), c.code


def test_no_table_maps_to_a_missing_id() -> None:
    for n, cids in CWE_NIST.items():
        assert weakness(n) is not None, f"CWE_NIST: CWE-{n} is not in the CWE list"
        assert all(control(cid) for cid in cids), f"CWE_NIST[{n}] names a missing control"
    codes = {c.code for c in CODES}
    for code, cids in CODE_NIST.items():
        assert code in codes, f"CODE_NIST: {code} is not a code"
        assert all(control(cid) for cid in cids), f"CODE_NIST[{code}] names a missing control"
    for code, cwes in CWE_ADDED.items():
        c = by_code(code)
        assert c is not None, f"CWE_ADDED: {code} is not a code"
        assert c.owasp, f"{code}: a code with a CWE has an OWASP category"
        assert all(weakness(n) for n in cwes), f"CWE_ADDED[{code}] names a missing CWE"


def test_no_code_uses_a_cwe_mitre_prohibits_for_mapping() -> None:
    for c in CODES:
        for n in c.cwe:
            w = weakness(n)
            assert w is not None and w.usage != "Prohibited", f"{c.code}: CWE-{n} {w}"


def test_labels_follow_the_cwe_unless_named_and_repeats_follow_their_code() -> None:
    hsts = by_code("SF-SEC-101")
    assert hsts is not None and hsts.cwe == (319,) and hsts.nist == ("SC-8", "SC-8(1)")
    sqli = by_code("SF-SEC-601")
    assert sqli is not None and sqli.nist == ("SI-10",)
    zap_csp, csp = by_code("SF-SEC-621"), by_code("SF-SEC-103")
    assert zap_csp is not None and csp is not None and zap_csp.nist == csp.nist == ("SC-18",)
    # A CWE added where the code had none.
    env = by_code("SF-SEC-617")
    assert env is not None and env.cwe == (538,) and env.nist == ("AC-22",)
    # None on purpose: speed findings, and a key that is meant to be public.
    speed = by_code("SF-SPD-101")
    public_key = by_code("SF-EXP-613")
    assert speed is not None and speed.nist == ()
    assert public_key is not None and public_key.cwe and public_key.nist == ()


def test_data_file_is_ids_and_short_names_only() -> None:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    assert data["nist"]["title"] == "NIST SP 800-53 Rev. 5" and data["nist"]["version"]
    assert data["cwe"]["title"] == "MITRE CWE" and data["cwe"]["version"]
    controls = data["nist"]["controls"]
    assert controls["SC-8(1)"] == "Cryptographic Protection"
    assert list(controls) == sorted(controls, key=control_sort_key)
    entries = data["cwe"]["entries"]
    assert entries["319"][0] == "Cleartext Transmission of Sensitive Information"
    assert all(len(v) == 3 and len(v[0]) < 200 for v in entries.values())
    assert DATA.stat().st_size < 300_000


def test_catalogue_names_every_label_in_use() -> None:
    data = json.loads(render())
    used_nist = {cid for c in data["codes"] for cid in c["nist"]}
    used_cwe = {n for c in data["codes"] for n in c["cwe"]}
    assert {x["id"] for x in data["nist"]["controls"]} == used_nist
    assert {x["id"] for x in data["cwe"]["weaknesses"]} == used_cwe
    sc8 = next(x for x in data["nist"]["controls"] if x["id"] == "SC-8")
    assert sc8 == {
        "id": "SC-8",
        "name": "Transmission Confidentiality and Integrity",
        "family": "System and Communications Protection",
    }
    cwe319 = next(x for x in data["cwe"]["weaknesses"] if x["id"] == 319)
    assert cwe319["url"] == "https://cwe.mitre.org/data/definitions/319.html"
