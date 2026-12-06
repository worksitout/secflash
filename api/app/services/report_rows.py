"""Report rows: open findings grouped into one row per kind of finding (per SF code, or per check_id
under a catch-all code), with the code, where it was found, which check found it (and which other
check found the same thing), when it was first seen, the evidence as text and the preset text;
all_rows and report_rows list a built report's row dicts.
Uses: core.codes, core.code_flow, core.host_facts, core.scoring, core.secret_places,
worker.jobs.speed_parse (devices_of), app.models, app.schemas.
Used by: app.services.reports, app.services.report_groups, app.services.report_pdf, tests.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.models import Finding
from app.schemas.findings import FindingOut
from core.checks import NO_RECHECK
from core.code_flow import flow_texts, skipped_text
from core.codes import Code, group_for, row_code
from core.findings import SEVERITY_RANK, Severity
from core.host_facts import is_host_fact, is_issue
from core.scoring import finding_points
from core.secret_places import place_lines, places_count, shown_place
from worker.jobs.speed_parse import devices_of

SOURCE_LABEL = {
    "headers": "Headers check",
    "tls": "TLS check",
    "email_dns": "Email DNS check",
    "speed": "PageSpeed Insights",
    "page_visit": "Page visit",
    "js_checks": "JavaScript checks",
    "exposed": "Exposed files",
    "code_scan": "Code scan",
    "build_check": "Build check",
    "zap": "ZAP",
    "load_test": "Load test",
    "attack_surface": "Attack surface",
    "lookalike": "Look-alike domains",
    "re_static": "RE static",
    "re_probe": "RE probe",
    "waf_present": "Web firewall check",
    "cors": "CORS check",
    "dns_hygiene": "DNS hygiene check",
    "admin_panels": "Admin panels check",
    "api_test": "API test (Schemathesis)",
    "kev_check": "Known-exploited holes",
    "uptime": "Uptime",
}
ZAP_CONFIDENCE = {"1": "Low", "2": "Medium", "3": "High", "4": "Confirmed"}
# Evidence keys that the row already shows elsewhere, or that are internal (fix_prompt is what the
# report's Copy fix prompt copies; it isn't evidence).
_HIDDEN = {
    "devices",
    "per_device",
    "strategy",
    "possible",
    "plugin_id",
    "confidence",
    "scan_type",
    "fix_prompt",
}
MAX_VALUE = 2000
MAX_LOCATIONS = 20


def source_label(f: Finding) -> str:
    ev = f.evidence or {}
    if f.source == "zap":
        kind = "active" if ev.get("scan_type", "passive") != "passive" else "passive"
        return f"ZAP {kind} · rule {ev.get('plugin_id') or f.check_id.removeprefix('zap.')}"
    if f.source == "speed" and f.check_id.startswith(("speed.", "crux.")):
        return f"PageSpeed Insights · {' and '.join(devices_of(ev))}"
    if f.check_id.startswith("nuclei."):
        return f"Nuclei · {f.check_id.removeprefix('nuclei.')}"
    return SOURCE_LABEL.get(f.source, f.source)


def _scalar(v: Any) -> str:
    if isinstance(v, str):
        return v
    return json.dumps(v, ensure_ascii=False, default=str)


def _clip(text: str) -> str:
    """Long values whole up to MAX_VALUE characters; past that, cut at the last line or sentence end
    (never mid-word) and say so."""
    if len(text) <= MAX_VALUE:
        return text
    head = text[:MAX_VALUE]
    cut = max(head.rfind("\n"), head.rfind(". "), head.rfind(", "), head.rfind(" "))
    return (
        head[: cut if cut > MAX_VALUE // 2 else MAX_VALUE].rstrip() + f" … ({len(text)} characters)"
    )


def _flow_lines(ev: dict[str, Any]) -> list[str]:
    """A code finding's data flows, one step per line under the place they lead to."""
    lines: list[str] = []
    for flow in flow_texts(ev):
        lines.append(f"flow to line {flow.line}:")
        lines += [f"  {label}: {where}" for label, where in flow.steps]
        if flow.skipped:
            lines.append(f"  ({skipped_text(flow.skipped)})")
    return lines


def evidence_text(f: Finding) -> str:
    """The finding's evidence as plain lines, the way the report shows it."""
    ev = f.evidence or {}
    lines: list[str] = []
    if f.source == "zap":
        for u in ev.get("urls") or []:
            bits = [str(u.get("method") or "GET"), str(u.get("url") or "")]
            if u.get("param"):
                bits.append(f"param={u['param']}")
            lines.append("  ".join(bits))
            if u.get("evidence"):
                lines.append(f"  {u['evidence']}")
        return "\n".join(lines) or f.location
    per = ev.get("per_device")
    if isinstance(per, dict) and len(per) > 1:
        for device, dev in per.items():
            shown = dev.get("value", dev.get("p75", dev.get("detail", "")))
            lines.append(f"{device}: {_scalar(shown)}")
    for k, v in ev.items():
        if k in _HIDDEN or v in (None, "", [], {}):
            continue
        if k == "flows":
            lines += _flow_lines(ev)
        elif k == "places":
            # A leaked key's places (core.secret_places); one place is already in the lines.
            listed = place_lines(ev)
            if listed:
                lines += [f"places ({places_count(ev)}):", *(f"  {p}" for p in listed)]
        elif k == "places_count":
            continue
        elif isinstance(v, list) and all(not isinstance(i, dict | list) for i in v):
            lines.append(f"{k}:" if len(v) > 1 else f"{k}: {_scalar(v[0])}")
            if len(v) > 1:
                lines += [f"  {_scalar(i)}" for i in v[:10]]
        else:
            lines.append(f"{k}: {_clip(_scalar(v))}")
    return "\n".join(lines)


def epss_of(f: Finding) -> float:
    """A dependency finding's EPSS score in percent (the chance of an attack in 30 days); -1 for
    findings without one, so they sort after those that have one."""
    v = (f.evidence or {}).get("epss_percent")
    return float(v) if isinstance(v, int | float) else -1.0


def finding_order(f: Finding) -> tuple[int, int, float, int]:
    """Worst first; at the same severity the most confident, then the likelier attack (EPSS),
    then the oldest."""
    return (-SEVERITY_RANK[Severity(f.severity)], -(f.confidence or 0), -epss_of(f), f.id)


@dataclass
class Row:
    code: Code
    findings: list[Finding] = field(default_factory=list)
    also: list[str] = field(default_factory=list)
    # Findings merged into the row as "also found by": a row marked as expected takes them along.
    also_ids: list[int] = field(default_factory=list)

    @property
    def key(self) -> str:
        if self.code.catch_all:
            return f"{self.code.code}:{self.lead.check_id}"
        return self.code.code

    @property
    def lead(self) -> Finding:
        return max(
            self.findings,
            key=lambda f: (
                SEVERITY_RANK[Severity(f.severity)],
                f.confidence or 0,
                epss_of(f),
                -f.id,
            ),
        )

    @property
    def confidence(self) -> int:
        """Its lead finding's confidence level, 4 proven to 1 weak."""
        return self.lead.confidence or 0

    @property
    def epss(self) -> float:
        """The highest EPSS attack likelihood (percent) among its findings; -1 without one."""
        return max((epss_of(f) for f in self.findings), default=-1.0)

    @property
    def severity(self) -> str:
        return self.lead.severity

    @property
    def group(self) -> str:
        return group_for(self.code).key

    @property
    def devices(self) -> list[str]:
        """Devices a speed row was seen on; [] for rows that aren't per device."""
        out: set[str] = set()
        for f in self.findings:
            if f.source == "speed":
                out |= set(devices_of(f.evidence))
        return [d for d in ("mobile", "desktop") if d in out]

    @property
    def points(self) -> int:
        pts = [finding_points(self.group, f.check_id, f.severity) for f in self.findings]
        # Exposure counts each kind once; elsewhere each open finding costs its penalty.
        return max(pts) if self.group == "exposure" else sum(pts)


def make_rows(findings: list[Finding]) -> list[Row]:
    """One row per code (or per check_id under a catch-all). A ZAP rule that repeats one of our
    checks joins that check's row as "also found by" when that row exists."""
    rows: dict[str, Row] = {}
    dupes: list[tuple[Code, Finding]] = []
    for f in findings:
        if not is_issue(f.check_id, f.severity):
            continue  # a fact about the host, or Nuclei repeating our headers check: host_facts()
        code = row_code(f.check_id, f.category)
        if code is None:
            continue  # an app being down is Monitoring's, not a report's
        if code.same_as:
            dupes.append((code, f))
            continue
        key = f"{code.code}:{f.check_id}" if code.catch_all else code.code
        rows.setdefault(key, Row(code)).findings.append(f)
    for code, f in dupes:
        target = rows.get(code.same_as)
        if target is not None:
            label = (
                f"Also found by {source_label(f).replace(' passive', '').replace(' active', '')}"
            )
            if label not in target.also:
                target.also.append(label)
            target.also_ids.append(f.id)
            continue
        rows.setdefault(code.code, Row(code)).findings.append(f)
    for row in rows.values():
        row.findings.sort(key=finding_order)  # the places list starts with the likeliest attack
    return list(rows.values())


def host_facts(findings: list[Finding]) -> list[dict[str, Any]]:
    """Facts about the host (Nuclei "detect" results), one line each: what was seen and the
    (masked) values, for the report's "What we saw about the host" row."""
    out = []
    for f in sorted(findings, key=lambda f: f.title.lower()):
        if not is_host_fact(f.check_id, f.severity):
            continue
        ev = f.evidence or {}
        values = [str(v) for v in ev.get("extracted") or [] if v]
        if not values and ev.get("matcher"):
            values = [str(ev["matcher"])]
        out.append(
            {
                "finding_id": f.id,
                "title": f.title,
                "values": values,
                "where": f.location,
                "template": ev.get("template") or f.check_id.removeprefix("nuclei."),
            }
        )
    return out


# Locations carry an internal suffix that keeps findings apart ("...#zap-10098", "...#load"); the
# report shows the address without it.
_KEY_SUFFIX = re.compile(r"#(?:zap-\d+|load)$")


def shown_location(location: str) -> str:
    return _KEY_SUFFIX.sub("", location)


def _locations(row: Row) -> list[str]:
    # A leaked key's location names the key by an id; the report shows its main file.
    shown = (shown_location(shown_place(f.location, f.evidence)) for f in row.findings)
    return list(dict.fromkeys(loc for loc in shown if loc))


def _where(row: Row) -> str:
    locs = _locations(row)
    if len(locs) <= 1:
        return locs[0] if locs else ""
    return f"{locs[0]} · {len(locs)} places"


def row_out(row: Row, scan_start: datetime | None, scan_end: datetime | None) -> dict[str, Any]:
    lead = row.lead
    ev = lead.evidence or {}
    first = min(f.first_seen for f in row.findings)
    is_new = bool(
        scan_start
        and any(
            f.first_seen >= scan_start and (scan_end is None or f.first_seen <= scan_end)
            for f in row.findings
        )
    )
    code = row.code
    preset = code.preset
    text = "preset" if preset else ("check" if lead.fix else "none")
    locations = _locations(row)
    evidence = evidence_text(lead)
    if len(locations) > 1:
        evidence = "\n".join(locations[:MAX_LOCATIONS]) + ("\n\n" + evidence if evidence else "")
    out = FindingOut.model_validate(lead).model_dump(mode="json")
    out.update(
        {
            "key": row.key,
            "code": code.code,
            "code_name": code.name,
            "owasp": list(code.owasp),
            "cwe": list(code.cwe),
            "nist": list(code.nist),
            "group": row.group,
            "subgroup": code.subgroup,
            "where": _where(row),
            "locations": locations[:MAX_LOCATIONS],
            "count": len(row.findings),
            "finding_ids": [f.id for f in row.findings],
            "also_ids": row.also_ids,
            "source_label": source_label(lead),
            "zap_confidence": ZAP_CONFIDENCE.get(str(ev.get("confidence")))
            if lead.source == "zap"
            else None,
            "possible": bool(ev.get("possible")),
            "also_found_by": row.also,
            "first_seen": first.isoformat(),
            "is_new": is_new,
            "found": lead.summary or lead.title,
            "evidence_text": evidence,
            "text": text,
            "preset": {
                "why": preset.why,
                "steps": list(preset.steps),
                "snippet": {"lang": preset.snippet.lang, "code": preset.snippet.code}
                if preset.snippet
                else None,
                "examples": [{"lang": e.lang, "code": e.code} for e in preset.examples],
                "false_alarm": preset.false_alarm,
                "refs": [{"label": lb, "url": u} for lb, u in preset.refs],
            }
            if preset
            else None,
            "devices": row.devices,
            "points": row.points,
            "recheckable": lead.source != "uptime" and lead.source not in NO_RECHECK,
        }
    )
    return out


def all_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Every row dict of a built report, repeats included (a speed row per device)."""
    out: list[dict[str, Any]] = []
    for g in report.get("groups", []):
        subs = [s for d in g.get("devices", []) for s in d["subgroups"]]
        subs += g.get("subgroups", []) + g.get("shared", [])
        for s in subs:
            out += s["rows"]
    out += report.get("compact_rows", [])
    out += report.get("fix_first", [])
    return out


def report_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Every distinct row of a built report, one per key."""
    seen: dict[str, dict[str, Any]] = {}
    for r in all_rows(report):
        seen.setdefault(r["key"], r)
    return list(seen.values())
