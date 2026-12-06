"""ZAP's JSON report to findings: one finding per alert, risk and confidence mapped to our
severity, the rule ids that raised alerts, and each finding tagged passive or active. Pure
functions, for tests.
Uses: core.findings. Used by: worker.jobs.zap.
"""

import re
from typing import Any

from core.findings import Category, FindingIn, Severity

# ZAP risk code -> our severity. 3 High, 2 Medium, 1 Low, 0 Informational.
RISK = {"3": Severity.critical, "2": Severity.medium, "1": Severity.info, "0": Severity.info}
# ZAP confidence: 0 False Positive, 1 Low, 2 Medium, 3 High, 4 Confirmed. 0 means ZAP itself marked
# the alert a false positive; 1 is a guess, so it's shown as "possible" and never above info.
FALSE_POSITIVE, LOW_CONFIDENCE = "0", "1"
POSSIBLE_NOTE = "Possible issue: ZAP isn't sure about this one, so check it by hand before acting."
TAG = re.compile(r"<[^>]+>")


def _text(html: str, limit: int = 600) -> str:
    """ZAP descriptions and solutions are HTML; turn them into plain text."""
    out = TAG.sub(" ", html or "")
    out = out.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace("&quot;", '"')
    return " ".join(out.split())[:limit]


def parse_zap_report(report: dict[str, Any], *, sure_only: bool = False) -> list[FindingIn]:
    """One finding per ZAP alert (deduped by plugin). Instances give the affected URLs. Alerts ZAP
    marked false positive are dropped; low-confidence ones are capped at info and flagged
    `possible`, so they never look as serious as a confirmed issue. sure_only (report sensitivity
    "only sure findings") drops the low-confidence ones too."""
    out: list[FindingIn] = []
    for site in report.get("site") or []:
        for alert in site.get("alerts") or []:
            risk = str(alert.get("riskcode", "0"))
            confidence = str(alert.get("confidence", ""))
            if confidence == FALSE_POSITIVE:
                continue
            possible = confidence == LOW_CONFIDENCE
            if possible and sure_only:
                continue
            summary = _text(alert.get("desc", ""))
            instances = alert.get("instances") or []
            first = instances[0] if instances else {}
            uri = str(first.get("uri", site.get("@name", "")))
            name = alert.get("name") or alert.get("alert") or "ZAP finding"
            pid = alert.get("pluginid", "0")
            cwe = alert.get("cweid")
            out.append(
                FindingIn(
                    check_id=f"zap.{pid}",
                    category=Category.security,
                    severity=Severity.info if possible else RISK.get(risk, Severity.info),
                    title=name,
                    location=f"{uri}#zap-{pid}",
                    summary=f"{POSSIBLE_NOTE} {summary}".strip() if possible else summary,
                    evidence={
                        "plugin_id": pid,
                        "confidence": alert.get("confidence"),
                        **({"possible": True} if possible else {}),
                        "risk": alert.get("riskdesc"),
                        "cwe": cwe,
                        "reference": _text(alert.get("reference", ""), 300),
                        "urls": [
                            {
                                "url": i.get("uri"),
                                "method": i.get("method"),
                                "param": i.get("param") or None,
                                "evidence": (i.get("evidence") or "")[:200] or None,
                            }
                            for i in instances[:10]
                        ],
                    },
                    fix=_text(alert.get("solution", "")),
                )
            )
    return out


def plugin_ids(report: dict[str, Any]) -> set[str]:
    """The plugin (scan rule) ids that raised an alert in a ZAP report."""
    return {
        str(alert.get("pluginid", "0"))
        for site in report.get("site") or []
        for alert in site.get("alerts") or []
    }


def tag_scan_type(findings: list[FindingIn], mode: str, passive_ids: set[str] | None) -> None:
    """Mark each ZAP finding "passive" (a passive rule raised it: a baseline run can see it again)
    or "active" (only a full run can). ZAP's report has no passive/active field (its "sourceid" is
    a message id), and plugin id ranges are no reliable guide: the 90000s mix both kinds, e.g.
    90022 Application Error (passive) next to 90020 Command Injection (active), per ZAP's id
    registry https://github.com/zaproxy/zaproxy/blob/main/docs/scanners.md. So it is read from
    what ran: a baseline runs only passive rules, and in a full run the report written before the
    active scan holds only passive alerts. A rule first seen after it counts as active, the safe
    side (a baseline then never closes it). Without that report the type stays unknown and the
    mode decides (core.checks.zap_needs_active)."""
    for item in findings:
        pid = str(item.evidence.get("plugin_id", ""))
        if mode != "full":
            item.evidence["scan_type"] = "passive"
        elif passive_ids is not None:
            item.evidence["scan_type"] = "passive" if pid in passive_ids else "active"
