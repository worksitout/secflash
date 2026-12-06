"""The report's four groups, built from what ran in the scan: a group appears when one of its
checks ran, a subgroup when one of its own checks ran (with that check's outcome when it wasn't a
clean finish), and the rest are listed as "not checked" with the reason when known. Each subgroup
holds its rows (open findings) and its passed checks; Speed has them per device, and lists the
pages its test measured. Security's Firewall and hosting also holds the facts seen about the host
(not issues, not scored), and Code the SBOM's counts and download link, and what the code scan
could not read (core.scan_notes).
Each group says what its score rests on: basis is how many of its checks in this report looked,
out of those that belong to it here, and a group whose carrying checks (CARRIERS) all couldn't
run has no score, with the reason (no_score).
Uses: core (codes, scoring, scan_notes), app.services (report_rows, report_runs, sbom), app.models.
Used by: app.services.reports.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.models import App, Scan, SpeedRun
from app.services.report_rows import Row, row_out
from app.services.report_runs import BLOCKED, DONE, NOT_APPLICABLE, PARTIAL, Outcome, worst
from app.services.sbom import download_path
from core.checks import CHECKS, UPLOAD_ONLY
from core.codes import CODES, GROUPS, Group, Subgroup, resolve
from core.scan_notes import code_scan_notes
from core.scoring import GROUP_SCORE_KEY

DEVICE_LABEL = {"mobile": "Mobile", "desktop": "Desktop"}
# Speed subgroups and the Lighthouse category each one needs from PageSpeed Insights.
SPEED_CATEGORY = {100: "performance", 200: "accessibility", 300: "best-practices"}
BLURB = {
    "security": "Headers, encryption, the firewall in front of the site, third-party scripts, "
    "privacy, and ZAP's attack tests.",
    "exposure": "What someone reading your public files learns: source, routes, keys and "
    "leftovers.",
    "speed": "PageSpeed Insights (Lighthouse) per device, real-visitor numbers from Chrome, and "
    "how much traffic the site takes. The score is mobile performance, which Google ranks on.",
    "email": "Whether mail can be sent as your domain, and look-alike domains that could be used "
    "for phishing.",
}
HOW = {
    "security": "100 minus points per open issue: fix now −25, fix soon −8, good to know −1.",
    "exposure": "100 minus a weight per kind of giveaway, each kind counted once. Public source "
    "maps and secret keys weigh most.",
    "speed": "Google PageSpeed Insights' own performance score for mobile. Accessibility and best "
    "practices show their own Lighthouse scores per section; SEO is not part of SecFlash.",
    "email": "100 minus points per open issue: fix now −25, fix soon −8, good to know −1.",
}
# Results that count as "ran": the check looked, even if it was cut short.
LOOKED = {DONE, PARTIAL, BLOCKED}
# The checks a group's score stands on. When some were part of the report and none of them
# looked, the group has no score: the rest can't speak for it.
# Security: the headers check and the page visit (scripts, cookies, privacy) see the site itself.
# Exposure: what the frontend gives away is read from the page visit by re_static.
# Speed: PageSpeed's own score. Email: the DNS records (spoofing protection).
CARRIERS: dict[str, tuple[str, ...]] = {
    "security": ("headers", "page_visit"),
    "exposure": ("re_static", "page_visit"),
    "speed": ("speed",),
    "email": ("email_dns", "dns_hygiene"),
}
LAB_PASS = {
    "lcp_ms": (2500, "Largest contentful paint", "s"),
    "tbt_ms": (200, "Total blocking time", "ms"),
    "cls": (0.1, "Cumulative layout shift", ""),
}
CRUX_PASS = {
    "largest_contentful_paint": (2500, "LCP", "s"),
    "interaction_to_next_paint": (200, "INP", "ms"),
    "cumulative_layout_shift": (0.1, "CLS", ""),
}
MAX_LH_PASSES = 12
STORE_SUBGROUP = 900  # Security's Store rules: app store readiness, outside the counts and score
FACTS_SUBGROUP = 300  # Security's Firewall and hosting, where Nuclei's host checks belong
CODE_SUBGROUP = 700  # Security's Code, where the SBOM link goes


@dataclass
class Ctx:
    app: App
    scan: Scan
    outcomes: dict[str, Outcome]  # per job kind that ran in this scan
    results: dict[str, dict[str, Any]]  # this scan's stored result per source
    rows: list[Row]
    scores: dict[str, int | None]
    runs: list[SpeedRun] = field(default_factory=list)  # this scan's speed runs
    # Facts about the host (report_rows.host_facts): Security's Firewall and hosting shows them.
    facts: list[dict[str, Any]] = field(default_factory=list)
    start: datetime | None = None
    end: datetime | None = None

    @property
    def looked(self) -> set[str]:
        return {k for k, o in self.outcomes.items() if o.kind in LOOKED and o.looked}

    @property
    def finished(self) -> set[str]:
        """Checks that ran to the end: only these can say "passed" for what they didn't find."""
        return {k for k, o in self.outcomes.items() if o.kind == DONE}

    @property
    def speed_categories(self) -> list[str]:
        return list(self.results.get("speed", {}).get("categories") or ["performance"])

    @property
    def devices(self) -> list[str]:
        data = self.results.get("speed", {})
        return list(data.get("strategies") or ["mobile"])


def _fmt(v: float, unit: str) -> str:
    if unit == "s":
        return f"{v / 1000:.1f} s"
    if unit == "ms":
        return f"{round(v)} ms"
    return f"{v:.2f}"


def _passes(ctx: Ctx, g: Group, s: Subgroup, open_codes: set[str]) -> list[str]:
    """Checks that passed in this subgroup: the check ran and found nothing of that kind."""
    out: dict[str, str] = {}
    for source, data in ctx.results.items():
        if source not in ctx.looked or ctx.outcomes[source].kind == BLOCKED:
            continue
        for p in data.get("passed") or []:
            code = resolve(str(p.get("check_id", "")))
            mine = code and code.group_code == g.code and code.subgroup == s.number
            if code and mine and code.code not in open_codes:
                out.setdefault(code.code, str(p.get("title", code.passed)))
    for c in CODES:
        if c.group_code != g.code or c.subgroup != s.number or not c.passed:
            continue
        if c.code in open_codes or c.code in out or not set(c.sources) & ctx.finished:
            continue
        out[c.code] = c.passed
    return list(out.values())


def _speed_passes(ctx: Ctx, number: int, device: str) -> list[str]:
    runs = [r for r in ctx.runs if r.strategy == device]
    out: list[str] = []
    if number == 100:
        for attr, (good, name, unit) in LAB_PASS.items():
            vals = [getattr(r, attr) for r in runs if getattr(r, attr) is not None]
            if vals and max(vals) <= good:
                out.append(f"{name} {_fmt(max(vals), unit)}")
    if number == 400:
        crux = (_crux(ctx, device) or {}).get("origin") or {}
        for key, (good, name, unit) in CRUX_PASS.items():
            p75 = (crux.get(key) or {}).get("percentiles", {}).get("p75")
            if p75 is not None and float(p75) <= good:
                out.append(f"Real visitors: {name} {_fmt(float(p75), unit)} (p75)")
        return out
    cat = SPEED_CATEGORY.get(number)
    titles: list[str] = []
    for r in runs:
        titles += (r.details or {}).get("passed_audits", {}).get(cat or "", [])
    out += [t.replace("`", "") for t in dict.fromkeys(titles)][:MAX_LH_PASSES]
    return out


def _crux(ctx: Ctx, device: str) -> dict[str, Any] | None:
    data = ctx.results.get("speed", {})
    by_device = data.get("crux_by_device")
    if isinstance(by_device, dict):
        return by_device.get(device)
    return data.get("crux") if device == "mobile" else None


def _lighthouse(ctx: Ctx, number: int, device: str) -> int | None:
    runs = [r for r in ctx.runs if r.strategy == device]
    if number == 100:
        vals = [r.score for r in runs if r.score is not None]
    else:
        cat = SPEED_CATEGORY.get(number, "")
        vals = [(r.details or {}).get("category_scores", {}).get(cat) for r in runs]
        vals = [v for v in vals if v is not None]
    return round(sum(vals) / len(vals)) if vals else None


def tested_pages(ctx: Ctx) -> list[dict[str, Any]]:
    """The pages this scan's speed test measured, in the order measured, with each device's
    score."""
    out: dict[str, dict[str, int | None]] = {}
    for r in ctx.runs:
        out.setdefault(r.page_url, {})[r.strategy] = r.score
    return [{"url": url, "scores": scores} for url, scores in out.items()]


def device_score(ctx: Ctx, device: str) -> int | None:
    return _lighthouse(ctx, 100, device)


def _not_checked_reason(ctx: Ctx, g: Group, s: Subgroup) -> dict[str, Any]:
    if g.key == "security" and s.number == 700 and not ctx.app.repo:
        return {
            "name": s.name,
            "reason": "no repo connected",
            "action": {"label": "Connect a repo", "to": f"/apps/{ctx.app.id}/settings"},
        }
    if g.key == "speed" and "speed" in ctx.outcomes and s.number in SPEED_CATEGORY:
        return {"name": s.name, "reason": "not picked for this report's speed test"}
    return {"name": s.name, "reason": "not picked in this report"}


def _sub_out(
    ctx: Ctx, g: Group, s: Subgroup, sources: list[str], device: str | None
) -> dict[str, Any]:
    rows = [r for r in ctx.rows if r.group == g.key and r.code.subgroup == s.number]
    if device is not None:
        rows = [r for r in rows if not r.devices or device in r.devices]
    # Most severe first; at the same severity the most confident, then the likelier attack
    # (EPSS, dependency rows).
    rows.sort(key=lambda r: (-_rank(r.severity), -r.confidence, -r.epss, -r.points, r.code.code))
    # An outcome about one part of a check (real-visitor data) shows only in that part's subgroup.
    bad = worst(
        [
            o
            for o in (ctx.outcomes[k] for k in sources)
            if s.number in o.extra.get("only_subgroups", [s.number])
        ]
    )
    looked = [k for k in sources if k in ctx.looked]
    if g.key == "speed" and device is not None and s.number < 500:
        passed = _speed_passes(ctx, s.number, device) if looked else []
        if looked and s.number == 100:
            passed += _passes(ctx, g, s, {r.code.code for r in rows})
    else:
        passed = _passes(ctx, g, s, {r.code.code for r in rows}) if looked else []
    facts = ctx.facts if g.key == "security" and s.number == FACTS_SUBGROUP and looked else []
    empty = None
    if not looked:
        empty = None  # the outcome says why it couldn't run
    elif (
        g.key == "speed"
        and s.number == 400
        and device
        and not (_crux(ctx, device) or {}).get("origin")
    ):
        empty = (
            f"Not enough Chrome visitors on {device} yet. Google needs a few hundred visits a "
            "month before it shares real-visitor numbers."
        )
    elif not rows and not passed and bad is None and not facts:
        empty = "Nothing found."
    return {
        "number": s.number,
        "name": s.name,
        "range": f"SF-{g.code}-{s.number:03d}–{s.number + 99:03d}",
        "lighthouse": _lighthouse(ctx, s.number, device)
        if g.key == "speed" and device and s.number in SPEED_CATEGORY
        else None,
        "note": "Same for both devices" if g.key == "speed" and s.number == 500 else None,
        "ran": bool(looked),
        "outcome": bad.as_dict() if bad else None,
        "rows": [row_out(r, ctx.start, ctx.end) for r in rows],
        "passed": passed,
        "facts": facts,
        "sbom": _sbom(ctx) if g.key == "security" and s.number == CODE_SUBGROUP else None,
        # What the code scan could not read, one plain sentence each; [] when it read everything.
        "notes": code_scan_notes(ctx.results.get("code_scan"))
        if g.key == "security" and s.number == CODE_SUBGROUP and "code_scan" in looked
        else [],
        "empty": empty,
    }


def _sbom(ctx: Ctx) -> dict[str, Any] | None:
    """This scan's SBOM counts and the download link (the app's newest SBOM), when it made one."""
    data = (ctx.results.get("code_scan") or {}).get("sbom")
    if not isinstance(data, dict) or not data.get("stored"):
        return None
    return {
        "packages": data.get("packages", 0),
        "licenses": data.get("licenses", 0),
        # Packages with no licence anyone could read, per ecosystem (worker.jobs.licence_gaps).
        "no_licence": data.get("no_licence") or {},
        "href": download_path(ctx.app.id),
    }


def basis(ctx: Ctx, kinds: set[str], carried: bool) -> dict[str, int | bool]:
    """How many of a group's checks in this report looked, out of those that belong to it here
    (a check that doesn't apply to this app doesn't belong), and whether one of the checks that
    carry the group was among them."""
    mine = {k for k in kinds if ctx.outcomes[k].kind != NOT_APPLICABLE}
    return {"ran": len(mine & ctx.looked), "of": len(mine), "carried": carried}


def no_score(ctx: Ctx, group_key: str) -> str | None:
    """Why the group has no score: its carrying checks were in the report and none looked."""
    carried = [k for k in CARRIERS[group_key] if k in ctx.outcomes]
    if not carried or any(k in ctx.looked for k in carried):
        return None
    bad = worst([ctx.outcomes[k] for k in carried])
    note = bad.as_dict()["note"] if bad else ""
    first = note.split(". ")[0].rstrip(".")
    return f"No score. {first}." if first else "No score. Its checks didn't run."


def _rank(sev: str) -> int:
    return {"critical": 3, "medium": 2, "info": 1}.get(sev, 0)


def _subs_for(ctx: Ctx, g: Group) -> tuple[list[tuple[Subgroup, list[str]]], list[dict[str, Any]]]:
    """(subgroups that ran with the checks that cover them, subgroups not checked)."""
    ran: list[tuple[Subgroup, list[str]]] = []
    skipped: list[dict[str, Any]] = []
    for s in g.subgroups:
        sources = [k for k in s.sources if k in ctx.outcomes]
        speed_sub = g.key == "speed" and s.number in SPEED_CATEGORY and "speed" in sources
        if speed_sub and SPEED_CATEGORY[s.number] not in ctx.speed_categories:
            sources = []
        if sources:
            ran.append((s, sources))
        elif not set(s.sources) <= UPLOAD_ONLY:
            # A subgroup only an uploaded file fills (Mobile build) isn't "not picked" in a
            # report that had no file: it is left out.
            skipped.append(_not_checked_reason(ctx, g, s))
    others = [r for r in ctx.rows if r.group == g.key and r.code.subgroup == 0]
    if others and ran:
        ran.append((g.subgroup(0), sorted({k for _, src in ran for k in src})))
    return ran, skipped


def build_groups(ctx: Ctx, prev_scores: dict[str, Any] | None) -> list[dict[str, Any]]:
    out = []
    for g in GROUPS:
        ran, skipped = _subs_for(ctx, g)
        if not ran:
            continue
        group: dict[str, Any] = {
            "key": g.key,
            "code": g.code,
            "name": g.name,
            "blurb": BLURB[g.key],
            "how": HOW[g.key],
            "not_checked": skipped,
        }
        if g.key == "speed":
            devices = ctx.devices if "speed" in ctx.outcomes else []
            per_device: list[dict[str, Any]] = [
                {
                    "key": d,
                    "label": DEVICE_LABEL.get(d, d),
                    "score": device_score(ctx, d),
                    "subgroups": [
                        _sub_out(ctx, g, s, src, d) for s, src in ran if 0 < s.number < 500
                    ],
                }
                for d in devices
            ]
            shared = [
                _sub_out(ctx, g, s, src, None) for s, src in ran if s.number >= 500 or s.number == 0
            ]
            group["devices"] = per_device
            group["shared"] = shared
            group["pages"] = tested_pages(ctx)
            subs = [s for d in per_device for s in d["subgroups"]] + shared
            first = per_device[0]["score"] if per_device else None
            mobile = next((d["score"] for d in per_device if d["key"] == "mobile"), first)
            score = mobile if any(s["ran"] for s in subs) else None
        else:
            subs = [_sub_out(ctx, g, s, src, None) for s, src in ran]
            group["subgroups"] = subs
            # The email score is about spoofing protection: without the DNS check it says nothing.
            scored = [s for s in subs if g.key != "email" or s["number"] == 100]
            any_ran = any(s["ran"] for s in scored)
            score = ctx.scores.get(GROUP_SCORE_KEY[g.key]) if any_ran else None
        keys: dict[str, str] = {}
        for s in subs:
            if g.key == "security" and s["number"] == STORE_SUBGROUP:
                continue  # store rules are not security: they stay out of the counts
            for r in s["rows"]:
                keys[r["key"]] = r["severity"]
        counts = {
            k: sum(1 for v in keys.values() if v == k) for k in ("critical", "medium", "info")
        }
        passed = len({p for s in subs for p in s["passed"]})
        outcomes = [s["outcome"] for s in subs if s["outcome"]]
        prev = (prev_scores or {}).get(g.key)
        why_none = no_score(ctx, g.key)
        if why_none:
            score = None
        group.update(
            {
                "score": score,
                "basis": basis(
                    ctx,
                    {k for _, src in ran for k in src},
                    any(k in ctx.outcomes for k in CARRIERS[g.key]),
                ),
                "no_score": why_none,
                "delta": score - prev if isinstance(score, int) and isinstance(prev, int) else None,
                "counts": counts,
                "passed_count": passed,
                "clean": not keys and not outcomes and passed > 0,
                "outcome": min(outcomes, key=lambda o: _OUTCOME_ORDER.index(o["kind"]))
                if outcomes
                else None,
            }
        )
        out.append(group)
    return out


_OUTCOME_ORDER = ["crashed", "failed", "setup", "blocked", "partial", "not_applicable", "done"]


def not_checked_groups(ctx: Ctx, shown: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Groups with no check in this scan, and the checks that would cover them (for New scan)."""
    keys = {g["key"] for g in shown}
    out = []
    for g in GROUPS:
        if g.key in keys:
            continue
        kinds: list[str] = []
        for s in g.subgroups:
            for k in s.sources:
                c = CHECKS.get(k)
                if c is None or c.attack or k in ("js_checks", "re_static") or k in kinds:
                    continue
                if (k == "code_scan" and not ctx.app.repo) or k in UPLOAD_ONLY:
                    continue  # nothing to pull from, or it needs an uploaded file
                kinds.append(k)
        out.append({"key": g.key, "name": g.name, "kinds": kinds})
    return out


def group_scores(groups: list[dict[str, Any]]) -> dict[str, int | None]:
    return {g["key"]: g["score"] for g in groups}


def kept_scores(groups: list[dict[str, Any]]) -> dict[str, Any]:
    """What a scan keeps of its groups when it closes, beside the scores: what each score rests
    on, and why a group has none."""
    return {
        "basis": {g["key"]: g["basis"] for g in groups},
        "no_score": {g["key"]: g["no_score"] for g in groups if g["no_score"]},
    }
