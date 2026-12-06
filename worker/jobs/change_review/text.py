"""The words a pull request review writes on GitHub: the commit status line, the one summary
comment (found again by MARK and updated in place) and the comment on a changed line. The same
rules as the issues sync (worker.jobs.github_issue_text): never a secret value or evidence, a key
names only its type and place, advisory text is masked, and no text can mention people or inject
markup. Titles, file names and package names are our own words around names the pull request
already shows, so they are escaped but not masked (masking would cut long paths).

Uses: worker.jobs.github_issue_text (plain, escape, ZWSP), urllib. Used by:
worker.jobs.change_review.publish, tests.
"""

from typing import Any
from urllib.parse import quote

from worker.jobs.github_issue_text import ZWSP, escape, plain

MARK = "<!-- secflash-review -->"
CONTEXT = "SecFlash"
STATUS_MAX = 140  # GitHub's limit for a status description
MAX_LISTED = 30  # items in the summary; the rest are counted
MAX_PACKAGES = 10  # per package list in the summary
SEVERITY_WORD = {"critical": "Critical", "medium": "Medium", "info": "Info"}
FLOOR_WORD = {"critical": "critical", "medium": "medium or critical"}
FOOT = (
    "SecFlash looks only at what this pull request adds. Secret values and evidence stay in "
    "SecFlash. This doesn't replace a person reading the code."
)
PENDING = "Reviewing what this change adds"
COULD_NOT_RUN = "The review couldn't run. SecFlash has the reason."


def _name(text: str, cap: int) -> str:
    """Our own text around a file or package name: cut, escaped, and an @ that mentions no one."""
    return escape(text[:cap].replace("@", "@" + ZWSP))


def counts(items: list[dict[str, Any]]) -> str:
    """ "1 critical and 2 medium issues", "no issues"."""
    parts = [
        f"{n} {word}"
        for word in ("critical", "medium", "info")
        if (n := sum(1 for i in items if i["severity"] == word))
    ]
    if not parts:
        return "no issues"
    joined = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
    return f"{joined} issue{'s' if len(items) != 1 else ''}"


def _not_checked(result: dict[str, Any]) -> str:
    parts = result.get("unchecked") or []
    return f"Not checked: {', '.join(parts)}." if parts else ""


def status_line(result: dict[str, Any], verdict: str) -> str:
    """The status description: what the change adds, and what couldn't be checked."""
    total = len(result["items"]) + int(result.get("more_items") or 0)
    found = counts(result["items"]) if not result.get("more_items") else f"{total} issues"
    line = f"{'Failed' if verdict == 'fail' else 'Passed'}: this change adds {found}."
    line = f"{line} {_not_checked(result)}".strip()
    return line if len(line) <= STATUS_MAX else line[: STATUS_MAX - 1] + "…"


def _where(item: dict[str, Any], repo: str, head: str) -> str:
    """The place as a link to the file at the reviewed commit; names from the repo are escaped."""
    file = str(item.get("file") or "")
    if not file:
        return ""
    line = item.get("line")
    shown = _name(f"{file}:{line}" if line else file, 300)
    url = f"https://github.com/{repo}/blob/{head}/{quote(file)}"
    return f"[{shown}]({url}#L{line})" if line else f"[{shown}]({url})"


def _facts(item: dict[str, Any]) -> str:
    facts = []
    if item.get("known_exploited"):
        facts.append("attackers are using it (CISA KEV)")
    if item.get("epss_percent") is not None:
        facts.append(f"EPSS {item['epss_percent']}%")
    if item.get("dev_only"):
        facts.append("dev only")
    if item.get("on_live_site"):
        facts.append("also on the live site")
    return f" ({', '.join(facts)})" if facts else ""


def _fix(item: dict[str, Any]) -> str:
    return _name(str(item.get("fix") or ""), 400)


def _line(item: dict[str, Any], repo: str, head: str) -> str:
    where = _where(item, repo, head)
    title = _name(str(item["title"]), 200)
    out = f"- **{SEVERITY_WORD.get(item['severity'], 'Info')}** `{item['code']}` {title}"
    out += _facts(item) + (f" · {where}" if where else "")
    fix = _fix(item)
    return f"{out}\n  How to fix: {fix}" if fix else out


def _package(p: dict[str, Any]) -> str:
    text = _name(f"{p['name']} {p['version']}", 120)
    if p.get("was"):
        text += f" (was {_name(str(p['was']), 60)})"
    return text + (", dev only" if p.get("dev") else "")


def _package_lines(packages: dict[str, Any] | None) -> list[str]:
    if not packages:
        return []
    totals = packages["totals"]
    if not (totals["added"] or totals["removed"] or totals["changed"]):
        return []
    head = (
        f"**Packages:** {totals['added']} added, {totals['removed']} removed, "
        f"{totals['changed']} changed version"
    )
    if totals["major"]:
        head += f", {totals['major']} of them a major jump"
    out = [head + "."]
    majors = [p for p in packages["changed"] if p["major"]]
    for label, rows, total in (
        ("Added", packages["added"], totals["added"]),
        ("Major jump", majors, totals["major"]),
    ):
        if not rows:
            continue
        more = total - min(len(rows), MAX_PACKAGES)
        listed = ", ".join(_package(p) for p in rows[:MAX_PACKAGES])
        out.append(f"- {label}: {listed}" + (f" and {more} more" if more > 0 else ""))
    return out


def summary(
    repo: str, head: str, result: dict[str, Any], verdict: str, floor: str, base: str = ""
) -> str:
    """The summary comment, as Markdown. base: SecFlash's public address, "" when it has none."""
    items = result["items"]
    hidden = int(result.get("more_items") or 0) + max(0, len(items) - MAX_LISTED)
    word = "failed" if verdict == "fail" else "passed"
    out = [
        MARK,
        f"### SecFlash review {word}",
        f"Commit `{head[:7]}` adds {counts(items)}. The check fails on "
        f"{FLOOR_WORD.get(floor, 'critical')} issues.",
    ]
    if items:
        out.append("\n".join(_line(i, repo, head) for i in items[:MAX_LISTED]))
    if hidden:
        out.append(f"{hidden} more {'is' if hidden == 1 else 'are'} listed in SecFlash.")
    packages = _package_lines(result.get("packages"))
    if packages:
        out.append("\n".join(packages))
    if result.get("unchecked"):
        out.append(_not_checked(result))
    if base:
        out.append(f"[Open in SecFlash]({base}/monitoring/repo-updates)")
    out.append(f"<sub>{FOOT}</sub>")
    return "\n\n".join(out)


def line_comment(item: dict[str, Any]) -> str:
    """The comment on a changed line. A key names only its type: the value stays in SecFlash."""
    title = _name(str(item["title"]), 200)
    out = [f"**`{item['code']}` {title}** ({item['severity']})"]
    if item.get("leak"):
        out.append("The value itself stays in SecFlash.")
    elif item.get("summary"):
        out.append(escape(plain(str(item["summary"]), 600)))
    fix = _fix(item)
    if fix:
        out.append(f"How to fix: {fix}")
    return "\n\n".join(out)
