"""The prompt library: single prompts outside the pen-test chain (fix one finding kind, packages,
monitoring, check as you write per stack, compliance), one Markdown file each under
library/<group>/, starting with a front-matter block (id, title, group, tags, tasks, needs,
handover), then the file's own header comment, then the prompt in the slots of
the agent instruction template (scripts/check_prompt.py).
Uses: the standard library only (scripts/check_prompt.py loads this file by path).
Used by: app.agent_roles (LIBRARY), app.mcp_server (one MCP prompt each), scripts/check_prompt.py,
tests/test_agent_library.py.
"""

import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path

DIR = Path(__file__).parent / "library"
GROUPS = ("fix", "packages", "monitoring", "write", "compliance")
# The filter values a library prompt may be tagged with: the ids of the six filter groups of
# the agents page's filters, the library's tags.
TAGS: dict[str, tuple[str, ...]] = {
    "target": ("web", "api", "mobile", "server", "code", "cloud"),
    "access": ("none", "user1", "user2", "admin", "source", "serverlogin"),
    "features": (
        "signin",
        "payments",
        "uploads",
        "ugc",
        "ai",
        "webhooks",
        "adminpanel",
        "teams",
        "publicapi",
        "email",
    ),
    "stack": (
        "supabase",
        "firebase",
        "nextjs",
        "stripe",
        "rails",
        "django",
        "laravel",
        "express",
        "wordpress",
        "spring",
        "dotnet",
        "expo",
        "flutter",
        "vercel",
        "netlify",
        "cloudflare",
        "docker",
    ),
    "push": ("look", "marker", "attack"),
    "compliance": ("gdpr", "pci", "hipaa", "coppa"),
}
# The library prompts that only work with SecFlash: they read its own history (alerts, scans,
# monitors). Every other library prompt works on its own, SecFlash is optional help. The pen-test
# chain always needs it (served.needs_secflash).
NEEDS_SECFLASH = frozenset(
    {
        "monitoring_triage_alert",
        "monitoring_weekly_summary",
        "monitoring_what_changed",
        "monitoring_monitors",
    }
)
KEYS = ("id", "title", "group", "tags", "tasks", "needs", "handover")
FRONT = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)
HEADER = re.compile(r"\A\s*<!--.*?-->\s*", re.DOTALL)


@dataclass(frozen=True)
class LibraryPrompt:
    id: str  # also the MCP prompt name
    title: str
    group: str
    tags: tuple[str, ...]  # "group:value", such as "stack:nextjs"
    tasks: tuple[str, ...]  # ids in the agents page's task index
    needs: tuple[str, ...]  # the SecFlash tools it calls
    handover: str  # its schema in handover_schemas.json
    file: str  # relative to this folder: library/<group>/<slug>.md


def front_matter(text: str) -> dict[str, str | list[str]]:
    """The front-matter block as a dict: "key: value", a list written as [a, b, c]."""
    m = FRONT.match(text)
    if not m:
        raise ValueError("no front-matter block")
    out: dict[str, str | list[str]] = {}
    for line in m.group(1).splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            raise ValueError(f"front matter: no colon in {line!r}")
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            out[key.strip()] = [v.strip() for v in value[1:-1].split(",") if v.strip()]
        else:
            out[key.strip()] = value
    return out


def body(text: str) -> str:
    """The prompt the agent is given: no front matter, no header comment."""
    return HEADER.sub("", FRONT.sub("", text, count=1), count=1).strip()


def _list(meta: dict[str, str | list[str]], key: str) -> tuple[str, ...]:
    value = meta.get(key, [])
    return tuple(value) if isinstance(value, list) else (value,)


def _one(path: Path) -> LibraryPrompt:
    meta = front_matter(path.read_text(encoding="utf-8"))
    missing = [k for k in KEYS if k not in meta]
    if missing:
        raise ValueError(f"{path.name}: front matter lacks {missing}")
    return LibraryPrompt(
        id=str(meta["id"]),
        title=str(meta["title"]),
        group=str(meta["group"]),
        tags=_list(meta, "tags"),
        tasks=_list(meta, "tasks"),
        needs=_list(meta, "needs"),
        handover=str(meta["handover"]),
        file=path.relative_to(DIR.parent).as_posix(),
    )


@cache
def prompts() -> tuple[LibraryPrompt, ...]:
    """Every library prompt, by group in GROUPS order, then by file name."""
    files = sorted(DIR.glob("*/*.md"), key=lambda p: (GROUPS.index(p.parent.name), p.name))
    return tuple(_one(p) for p in files)


def text(prompt: LibraryPrompt) -> str:
    return body((DIR.parent / prompt.file).read_text(encoding="utf-8")) + "\n"
