"""Per-scan ZAP options from the New scan pop-up: allowed values, safe bounds and defaults, and how
each maps to ZAP's Automation Framework (speed -> thread counts and a delay, tech stack -> context
technology excludes, what to test for -> active scan rules switched off, report sensitivity ->
alert threshold). Unknown or out-of-range values fall back to the defaults.

Uses: nothing. Used by: app.services.scans (when a scan is queued), worker.jobs.zap, zap_plan.
"""

from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

MODES = ("baseline", "full")


@dataclass(frozen=True)
class Speed:
    spider_threads: int  # spider job: threadCount
    ajax_browsers: int  # spiderAjax job: numberOfBrowsers
    scan_threads: int  # activeScan job: threadPerHost
    delay_ms: int  # activeScan job: delayInMs (the spider has no delay setting)


# ZAP's own defaults are 2 threads per CPU core with no delay (spider threadCount, activeScan
# threadPerHost), i.e. 4 on this 2-core box. "gentle" is the default: most apps scanned are live
# production sites behind a firewall, one active thread with a pause between requests stays well
# under rate limits and leaves headroom in ZAP's 1 GB heap, and the scan's
# max minutes caps the time anyway. "fast" is for a staging copy.
SPEEDS: dict[str, Speed] = {
    "gentle": Speed(spider_threads=2, ajax_browsers=1, scan_threads=1, delay_ms=200),
    "normal": Speed(spider_threads=4, ajax_browsers=1, scan_threads=2, delay_ms=50),
    "fast": Speed(spider_threads=8, ajax_browsers=2, scan_threads=4, delay_ms=0),
}
DEFAULT_SPEED = "gentle"

# Technologies the pop-up offers, keyed by our id, valued by ZAP's tech name. ZAP accepts the full
# dotted name (Tech.toString(), e.g. "Db.MySQL") or the last part, case-insensitively, and only
# warns on an unknown one (TechnologyUtils.getTech). Names from ZAP's Tech.java:
# https://github.com/zaproxy/zaproxy/blob/main/zap/src/main/java/org/zaproxy/zap/model/Tech.java
# and https://www.zaproxy.org/techtags/. ZAP has no CMS tags (WordPress etc.), so none are offered.
TECH: dict[str, str] = {
    "php": "Language.PHP",
    "java": "Language.Java",
    "asp": "Language.ASP",
    "python": "Language.Python",
    "ruby": "Language.Ruby",
    "javascript": "Language.JavaScript",
    "mysql": "Db.MySQL",
    "mariadb": "Db.MariaDB",
    "postgresql": "Db.PostgreSQL",
    "mssql": "Db.Microsoft SQL Server",
    "oracle": "Db.Oracle",
    "sqlite": "Db.SQLite",
    "mongodb": "Db.MongoDB",
    "apache": "WS.Apache",
    "iis": "WS.IIS",
    "tomcat": "WS.Tomcat",
    "linux": "OS.Linux",
    "windows": "OS.Windows",
}

# What to test for (active scan only): broad groups of active scan rules, by rule id. An unticked
# group's rules get threshold "Off" in the scan policy. Ids and names from ZAP's registry,
# https://github.com/zaproxy/zaproxy/blob/main/docs/scanners.md, all active rules
# (https://www.zaproxy.org/docs/alerts/<id>/). Rules in no group always run.
TESTS: dict[str, tuple[int, ...]] = {
    # SQL Injection (+ MySQL, Hypersonic, Oracle, PostgreSQL, SQLite, MsSQL time based), NoSQL
    # Injection MongoDB (time based)
    "database": (40018, 40019, 40020, 40021, 40022, 40024, 40027, 90039),
    # Cross Site Scripting: reflected, persistent (attack, prime, spider), DOM
    "xss": (40012, 40014, 40016, 40017, 40026),
    # Code Injection, Command Injection, Xpath Injection, XXE, Server Side Template Injection (and
    # blind), CRLF injection, Server side include, Remote Code Execution CVE-2012-1823
    "code": (90019, 90020, 90021, 90023, 90035, 90036, 40003, 40009, 20018),
    # Directory browsing, Path traversal, Remote File Inclusion, Hidden File Scanner, Backup File
    # Disclosure
    "files": (0, 6, 7, 40035, 10095),
    # Server Side Request Forgery
    "ssrf": (40046,),
}

# Report sensitivity -> ZAP alert threshold (Low raises more alerts, High only the surest).
# Passive rules have no policy-wide threshold in the plan, so "sure" also drops ZAP's own
# low-confidence alerts when the report is read (worker.jobs.zap_parse).
SENSITIVITY: dict[str, str] = {"sure": "High", "normal": "Medium", "all": "Low"}
DEFAULT_SENSITIVITY = "normal"

STRENGTHS = {"low": "Low", "medium": "Medium", "high": "High"}  # "Insane" is never offered
DEFAULT_STRENGTH = "medium"
MINUTES = (2, 20)
DEFAULT_MINUTES = 10


def _pick(value: Any, allowed: Collection[str], default: str) -> str:
    return value if isinstance(value, str) and value in allowed else default


def _subset(value: Any, allowed: Collection[str]) -> list[str] | None:
    """The known ids in `value`, in our order; None ("all", the default) when it isn't a list, is
    empty, or names every one."""
    if not isinstance(value, list):
        return None
    picked = [k for k in allowed if k in value]
    if not picked or len(picked) == len(allowed):
        return None
    return picked


def _flag(value: Any) -> bool:
    return value is True


def normalize(raw: Any, mode: str) -> dict[str, Any]:
    """The options a ZAP run may use, cleaned: every key present, every value allowed. A baseline
    (passive) run keeps only what applies to it; the attack-only options are dropped."""
    opts = raw if isinstance(raw, dict) else {}
    minutes = opts.get("max_minutes")
    if isinstance(minutes, bool) or not isinstance(minutes, int | float):
        minutes = DEFAULT_MINUTES
    out: dict[str, Any] = {
        "max_minutes": int(min(max(minutes, MINUTES[0]), MINUTES[1])),
        "ajax": _flag(opts.get("ajax")),
        "speed": _pick(opts.get("speed"), SPEEDS, DEFAULT_SPEED),
        "tech": _subset(opts.get("tech"), TECH),
        "sensitivity": _pick(opts.get("sensitivity"), SENSITIVITY, DEFAULT_SENSITIVITY),
    }
    if mode == "full":
        out |= {
            "strength": _pick(opts.get("strength"), STRENGTHS, DEFAULT_STRENGTH),
            "tests": _subset(opts.get("tests"), TESTS),
            "logged_in": _flag(opts.get("logged_in")),
            "import_api": _flag(opts.get("import_api")),
            "import_graphql": _flag(opts.get("import_graphql")),
        }
    return out


def tech_excludes(tech: list[str] | None) -> list[str]:
    """ZAP tech names to exclude from the context: every offered technology not ticked."""
    if tech is None:
        return []
    return [name for key, name in TECH.items() if key not in tech]


def disabled_rules(tests: list[str] | None) -> list[int]:
    """Active scan rule ids switched off: those of every group not ticked."""
    if tests is None:
        return []
    return [rid for key, ids in TESTS.items() if key not in tests for rid in ids]
