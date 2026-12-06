"""Speed results to numbers and findings: summarises one PageSpeed Insights response (scores per
Lighthouse category, lab metrics, savings, failing and passing audits), picks the median run, turns
slow metrics, failing audits and CrUX numbers into findings, and merges the same finding seen on
mobile and desktop into one finding that lists both devices. Pure functions, for tests.
Uses: core.findings. Used by: worker.jobs.speed.
"""

import re
import statistics
from collections.abc import Iterable
from typing import Any

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity

RUNS = 3
# strategy -> CrUX form factor and the word used in finding titles.
FORM_FACTOR = {"mobile": ("PHONE", "phones"), "desktop": ("DESKTOP", "desktops")}
# Lighthouse category -> check_id prefix of its failing-audit findings. Performance audits are the
# savings ("opportunities"); SEO is never fetched.
AUDIT_PREFIX = {"accessibility": "speed.a11y.", "best-practices": "speed.bp."}
# Audits that never count as failing: shown for information, or not scored.
_SKIP_MODES = {"notApplicable", "manual", "informative", "error"}
MAX_AUDIT_ITEMS = 5
MAX_PASSED = 40

# (good up to, poor from) per metric, Google's Core Web Vitals thresholds.
LAB_THRESHOLDS = {
    "lcp_ms": (2500, 4000, "Largest Contentful Paint", "ms"),
    "tbt_ms": (200, 600, "Total Blocking Time", "ms"),
    "cls": (0.1, 0.25, "Cumulative Layout Shift", ""),
}
CRUX_THRESHOLDS = {
    "largest_contentful_paint": (2500, 4000, "LCP", "ms"),
    "interaction_to_next_paint": (200, 500, "INP", "ms"),
    "cumulative_layout_shift": (0.1, 0.25, "CLS", ""),
}
_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def _audit(lh: dict[str, Any], key: str) -> float | None:
    v = lh.get("audits", {}).get(key, {}).get("numericValue")
    return float(v) if v is not None else None


def _savings(a: dict[str, Any]) -> float:
    """Time an audit says it saves: overallSavingsMs (Lighthouse up to 12) or the biggest of its
    metricSavings (the newer insight audits)."""
    details = a.get("details") or {}
    saving = details.get("overallSavingsMs")
    if saving:
        return float(saving)
    ms = a.get("metricSavings") or {}
    return float(max((v for k, v in ms.items() if k in ("LCP", "FCP") and v), default=0))


def plain(text: str) -> str:
    """Lighthouse descriptions are markdown with 'Learn more' links: keep the words only."""
    out = _LINK.sub("", text or "")
    return " ".join(out.split()).rstrip(" .") + ("." if out.strip() else "")


def _items(a: dict[str, Any]) -> list[str]:
    """A few of the elements an audit flagged (HTML snippet or selector), for the evidence."""
    out = []
    for item in (a.get("details") or {}).get("items") or []:
        node = item.get("node") if isinstance(item, dict) else None
        if isinstance(node, dict):
            out.append(str(node.get("snippet") or node.get("selector") or "")[:200])
        elif isinstance(item, dict) and item.get("url"):
            out.append(str(item["url"])[:200])
        if len(out) >= MAX_AUDIT_ITEMS:
            break
    return [o for o in out if o]


def _audit_lists(
    lh: dict[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[str]]]:
    """Per Lighthouse category: failing audits (accessibility, best practices) and the titles of
    passing ones."""
    failing: dict[str, list[dict[str, Any]]] = {}
    passed: dict[str, list[str]] = {}
    audits = lh.get("audits", {})
    for cat in (*AUDIT_PREFIX, "performance"):
        refs = (lh.get("categories", {}).get(cat) or {}).get("auditRefs") or []
        for ref in refs:
            aid = ref.get("id", "")
            a = audits.get(aid) or {}
            score = a.get("score")
            if a.get("scoreDisplayMode") in _SKIP_MODES or score is None:
                continue
            if score >= 0.9:
                if len(passed.setdefault(cat, [])) < MAX_PASSED and ref.get("weight", 0):
                    passed[cat].append(a.get("title", aid))
            elif cat in AUDIT_PREFIX:
                failing.setdefault(cat, []).append(
                    {
                        "id": aid,
                        "title": a.get("title", aid),
                        "description": plain(a.get("description", "")),
                        "display": a.get("displayValue", ""),
                        "weight": ref.get("weight", 0),
                        "items": _items(a),
                    }
                )
    return failing, passed


def summarise(psi: dict[str, Any]) -> dict[str, Any]:
    """Pull the numbers we keep out of one PSI response."""
    lh = psi.get("lighthouseResult", {})
    score = lh.get("categories", {}).get("performance", {}).get("score")
    opportunities = []
    for aid, a in lh.get("audits", {}).items():
        details = a.get("details") or {}
        saving = _savings(a)
        is_saving = details.get("type") == "opportunity" or "metricSavings" in a
        if is_saving and saving >= 100 and (a.get("score") is None or a["score"] < 0.9):
            opportunities.append(
                {
                    "id": aid,
                    "title": a.get("title", aid),
                    "savings_ms": round(saving),
                    "display": a.get("displayValue", ""),
                }
            )
    opportunities.sort(key=lambda o: -o["savings_ms"])
    third = lh.get("audits", {}).get("third-party-summary", {}).get("details", {}).get("items", [])
    cats = {
        name: round(c["score"] * 100)
        for name, c in lh.get("categories", {}).items()
        if isinstance(c, dict) and c.get("score") is not None
    }
    failing, passed = _audit_lists(lh)
    return {
        "score": round(score * 100) if score is not None else None,
        "category_scores": cats,
        "lcp_ms": _audit(lh, "largest-contentful-paint"),
        "fcp_ms": _audit(lh, "first-contentful-paint"),
        "tbt_ms": _audit(lh, "total-blocking-time"),
        "cls": _audit(lh, "cumulative-layout-shift"),
        "si_ms": _audit(lh, "speed-index"),
        "total_bytes": int(_audit(lh, "total-byte-weight") or 0) or None,
        "opportunities": opportunities[:8],
        "failing_audits": failing,
        "passed_audits": passed,
        "third_party": [
            {
                "entity": (i.get("entity") or {}).get("text", "")
                if isinstance(i.get("entity"), dict)
                else str(i.get("entity", "")),
                "transfer_bytes": i.get("transferSize"),
                "blocking_ms": i.get("blockingTime"),
            }
            for i in third[:30]
        ],
    }


def pick_median(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """The whole run whose score is the median, so its numbers belong together."""
    scored = [r for r in runs if r.get("score") is not None]
    if not scored:
        return runs[0]
    med = statistics.median_low([r["score"] for r in scored])
    return next(r for r in scored if r["score"] == med)


def lab_findings(url: str, s: dict[str, Any], strategy: str = "mobile") -> list[FindingIn]:
    out = []
    for key, (good, poor, name, unit) in LAB_THRESHOLDS.items():
        v = s.get(key)
        if v is None or v <= good:
            continue
        sev = Severity.critical if v > poor else Severity.medium
        shown = f"{v / 1000:.1f} s" if unit == "ms" else f"{v:.2f}"
        out.append(
            FindingIn(
                check_id=f"speed.{key.removesuffix('_ms')}",
                category=Category.speed,
                severity=sev,
                title=f"{name} is {shown} (lab, {strategy})",
                location=url,
                summary=f"Google's target is under {good / 1000 if unit == 'ms' else good}"
                f"{' s' if unit == 'ms' else ''}. Median of {RUNS} PageSpeed Insights runs.",
                evidence={
                    "value": v,
                    "good": good,
                    "poor": poor,
                    "score": s.get("score"),
                    "strategy": strategy,
                },
                fix="See the biggest savings listed for this page on the Speed page.",
            )
        )
    for o in s.get("opportunities", []):
        if o["savings_ms"] < 300:
            continue
        out.append(
            FindingIn(
                check_id=f"speed.lh.{o['id']}",
                category=Category.speed,
                severity=Severity.medium if o["savings_ms"] >= 1000 else Severity.info,
                title=o["title"],
                location=url,
                summary=f"Lighthouse estimates this saves about {o['savings_ms'] / 1000:.1f} s.",
                evidence={
                    "savings_ms": o["savings_ms"],
                    "detail": o.get("display", ""),
                    "strategy": strategy,
                },
                fix=f"Lighthouse audit '{o['id']}'.",
            )
        )
    return out


def _audit_severity(category: str, audit: dict[str, Any]) -> Severity:
    if category == "best-practices":
        return Severity.medium if audit["id"] == "is-on-https" else Severity.info
    return Severity.medium if audit.get("weight", 0) >= 10 else Severity.info


def audit_findings(url: str, s: dict[str, Any], strategy: str = "mobile") -> list[FindingIn]:
    """One finding per failing accessibility or best-practices audit on this page."""
    out = []
    for cat, audits in (s.get("failing_audits") or {}).items():
        prefix = AUDIT_PREFIX.get(cat)
        if prefix is None:
            continue
        for a in audits:
            out.append(
                FindingIn(
                    check_id=f"speed.{'a11y' if cat == 'accessibility' else 'bp'}.{a['id']}",
                    category=Category.speed,
                    severity=_audit_severity(cat, a),
                    title=a["title"],
                    location=url,
                    summary=a.get("description", ""),
                    evidence={
                        "audit": a["id"],
                        "lighthouse_category": cat,
                        "detail": a.get("display", ""),
                        "items": a.get("items", []),
                        "strategy": strategy,
                    },
                    fix=f"Lighthouse audit '{a['id']}'.",
                )
            )
    return out


def crux_findings(
    location: str, metrics: dict[str, Any], device: str = "phones", strategy: str = "mobile"
) -> list[FindingIn]:
    out = []
    for key, (good, poor, name, unit) in CRUX_THRESHOLDS.items():
        p75 = metrics.get(key, {}).get("percentiles", {}).get("p75")
        if p75 is None:
            continue
        v = float(p75)
        if v <= good:
            continue
        shown = f"{v / 1000:.1f} s" if unit == "ms" else f"{v:.2f}"
        out.append(
            FindingIn(
                check_id=f"crux.{key}",
                category=Category.speed,
                severity=Severity.critical if v > poor else Severity.medium,
                title=f"Real visitors: {name} is {shown} (p75, {device})",
                location=location,
                summary="From Google's Chrome UX Report: 28 days of real Chrome visits.",
                evidence={"p75": v, "good": good, "poor": poor, "strategy": strategy},
                fix="Fix the lab findings first; real-user numbers follow within weeks.",
            )
        )
    return out


def devices_of(evidence: dict[str, Any] | None) -> list[str]:
    """The devices a speed finding was seen on. Findings from before both devices were measured
    only carry `strategy` (and the oldest nothing: those were mobile)."""
    ev = evidence or {}
    devs = ev.get("devices")
    if isinstance(devs, list) and devs:
        return [str(d) for d in devs]
    return [str(ev.get("strategy") or "mobile")]


def merge_devices(found: Iterable[FindingIn]) -> list[FindingIn]:
    """One finding per check_id and location: the same audit failing on mobile and desktop is one
    issue listing both devices. The worst device's text leads; each device's numbers are kept."""
    by_key: dict[tuple[str, str], list[FindingIn]] = {}
    for f in found:
        by_key.setdefault((f.check_id, f.location), []).append(f)
    out = []
    for group in by_key.values():
        group.sort(key=lambda f: -SEVERITY_RANK[f.severity])
        lead = group[0]
        per_device: dict[str, dict[str, Any]] = {}
        for f in group:
            for d in devices_of(f.evidence):
                per_device.setdefault(d, {**f.evidence})
        order = [d for d in FORM_FACTOR if d in per_device]
        out.append(
            lead.model_copy(
                update={"evidence": {**lead.evidence, "devices": order, "per_device": per_device}}
            )
        )
    return out


def carry_unmeasured(
    found: list[FindingIn], existing: dict[str, dict[str, Any]], measured: set[str], app_id: int
) -> list[FindingIn]:
    """A run that measured one device keeps what the other device saw before: an open finding's
    entry for a device not measured now is carried over (existing: fingerprint -> evidence)."""
    out = []
    for f in found:
        old = existing.get(f.fingerprint(app_id))
        if not old:
            out.append(f)
            continue
        per = dict(old.get("per_device") or {d: old for d in devices_of(old)})
        kept = {d: ev for d, ev in per.items() if d not in measured}
        if not kept:
            out.append(f)
            continue
        per_device = {**kept, **(f.evidence.get("per_device") or {})}
        devices = [d for d in FORM_FACTOR if d in per_device]
        out.append(
            f.model_copy(
                update={"evidence": {**f.evidence, "devices": devices, "per_device": per_device}}
            )
        )
    return out
