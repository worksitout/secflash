"""Filter texts for the pen-test prompts: picks the module files (modules/<group>/<name>.md) a run's
filters call for, fills their {placeholders} and puts each line under the task it changes, at the
role file's slot comments. At most 3 modules of 4 lines, never past 35 binding lines in all.
Uses: the .md files under modules/. Used by: app.agent_roles, tests/test_agent_roles.py.
"""

import re
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

HERE = Path(__file__).parent / "modules"
CAP = 35
MAX_MODULES = 3
MAX_LINES = 4
SLOT = re.compile(r"^[ \t]*<!-- slot: ([a-z, ]+) -->[ \t]*(?:\n|$)", re.MULTILINE)
HEADER = re.compile(r"\A\s*<!--.*?-->\s*", re.DOTALL)
LIST_LINE = re.compile(r"^\s*(\d+\.|-)\s+\S")
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
COND = re.compile(r"^\[(targets|values) ([a-z0-9, ]+)\] |^\[code\] ")
# Which slot a module group fills: the push level fills the access slot, the Planner's shared
# chain text the features slot.
SLOT_OF = {
    "access": "access",
    "push": "access",
    "target": "target",
    "feature": "features",
    "chain": "features",
    "stack": "stack",
    "compliance": "compliance",
}
MAX_STACK = 2


@dataclass(frozen=True)
class Line:
    text: str
    targets: tuple[str, ...] = ()
    values: tuple[str, ...] = ()
    code: bool = False


@dataclass(frozen=True)
class Module:
    id: str  # "<group>/<name>", the file's path under modules/
    group: str
    values: tuple[str, ...]
    targets: tuple[str, ...]
    title: str
    vars: dict[tuple[str, str, str], str] = field(default_factory=dict)  # (name, by, key)
    lines: dict[str, tuple[Line, ...]] = field(default_factory=dict)  # prompt id -> lines


@dataclass(frozen=True)
class Picks:
    """One run's filters, as the scope note's filters line holds them."""

    target: str = "web"
    access: tuple[str, ...] = ()
    push: str = "look"
    features: tuple[str, ...] = ()
    stack: tuple[str, ...] = ()
    compliance: tuple[str, ...] = ()

    @property
    def code(self) -> bool:
        return self.target == "code" or "source" in self.access


def strip_slots(text: str) -> str:
    """The prompt with its slot comments taken out: what the agent gets with no filter texts."""
    return SLOT.sub("", text)


def _parse(path: Path) -> Module:
    body = HEADER.sub("", path.read_text(encoding="utf-8"))
    head: dict[str, str] = {}
    vars_: dict[tuple[str, str, str], str] = {}
    lines: dict[str, list[Line]] = {}
    section = ""
    for raw in body.splitlines():
        if raw.startswith("## "):
            section = raw[3:].strip()
            continue
        if not raw.strip():
            continue
        if not section:
            key, _, value = raw.partition(":")
            head[key.strip()] = value.strip()
        elif section == "vars":
            spec, _, text = raw[2:].partition(": ")
            name, by, key = spec.split()
            vars_[(name, by, key)] = text
        else:
            text = raw[2:]
            targets: tuple[str, ...] = ()
            values: tuple[str, ...] = ()
            code = False
            while m := COND.match(text):
                if m.group(1) == "targets":
                    targets = tuple(v.strip() for v in m.group(2).split(","))
                elif m.group(1) == "values":
                    values = tuple(v.strip() for v in m.group(2).split(","))
                else:
                    code = True
                text = text[m.end() :]
            lines.setdefault(section, []).append(Line(text, targets, values, code))

    def split(v: str) -> tuple[str, ...]:
        return () if v in ("", "none") else tuple(x.strip() for x in v.split(","))

    return Module(
        id=f"{path.parent.name}/{path.stem}",
        group=head["group"],
        values=split(head.get("values", "")),
        targets=split(head.get("targets", "")),
        title=head.get("title", path.stem),
        vars=vars_,
        lines={k: tuple(v) for k, v in lines.items()},
    )


@cache
def modules() -> tuple[Module, ...]:
    return tuple(_parse(p) for p in sorted(HERE.glob("*/*.md")))


def _fill(
    text: str, mod: Module, value: str, prompt: str, picks: Picks, runtime: dict[str, str]
) -> str | None:
    """The line with its placeholders filled from the module's vars, then from what SecFlash knows
    (runtime); None when one stays empty, so the line is left out."""
    keys = {"target": picks.target, "value": value, "prompt": prompt}

    def sub(m: re.Match[str]) -> str:
        name = m.group(1)
        for by, key in keys.items():
            if (name, by, key) in mod.vars:
                return mod.vars[(name, by, key)]
        return runtime.get(name) or m.group(0)

    for _ in range(3):  # a var's text can hold a placeholder of its own
        text = PLACEHOLDER.sub(sub, text)
    return None if PLACEHOLDER.search(text) else text


def _picked(picks: Picks) -> list[tuple[str, str]]:
    """(group, value) in the fixed slot order: access, target, features, stack, compliance."""
    out = [("access", a) for a in picks.access] + [("push", picks.push), ("target", picks.target)]
    out += [("feature", f) for f in picks.features] + [("chain", "")]
    out += [("stack", s) for s in picks.stack[:MAX_STACK]]
    return out + [("compliance", c) for c in picks.compliance]


def module_lines(
    prompt: str, picks: Picks, runtime: dict[str, str] | None = None
) -> list[tuple[Module, str, list[str]]]:
    """(module, the value it serves, its filled lines) for one prompt, in slot order, before caps.
    A shared block (several values) appears once per value picked; the chain block once."""
    runtime = runtime or {}
    out: list[tuple[Module, str, list[str]]] = []
    seen: set[str] = set()
    for group, value in _picked(picks):
        for mod in modules():
            if mod.group != group or (mod.values and value not in mod.values):
                continue
            if mod.targets and picks.target not in mod.targets:
                continue
            key = f"{mod.id}:{value}"
            if key in seen:
                continue
            seen.add(key)
            filled = []
            for line in mod.lines.get(prompt, ()):
                if line.targets and picks.target not in line.targets:
                    continue
                if line.values and value not in line.values:
                    continue
                if line.code and not picks.code:
                    continue
                text = _fill(line.text, mod, value, prompt, picks, runtime)
                if text and text not in filled:
                    filled.append(text)
            if filled:
                out.append((mod, value, filled))
    return out


def count_binding(text: str) -> int:
    """Numbered or dashed lines outside fences and outside Input and Examples, as check_prompt.py
    counts them."""
    total, fenced, section = 0, False, ""
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if section not in ("Examples", "Input") and LIST_LINE.match(line):
            total += 1
    return total


def compose(text: str, prompt: str, picks: Picks, runtime: dict[str, str] | None = None) -> str:
    """The role text with the filter texts for these picks in its slots, slot comments removed.
    A group with no slot in this role adds nothing. The 3 modules are taken one per slot first
    (access, target, features, stack, compliance), then a second per slot, and so on, so two
    feature picks do not push the stack out; they keep that slot order in the text."""
    slots = [(m, {s.strip() for s in m.group(1).split(",")}) for m in SLOT.finditer(text)]
    named = set().union(*(s for _, s in slots)) if slots else set()
    budget = min(MAX_MODULES * MAX_LINES, CAP - count_binding(strip_slots(text)))
    found = [
        (i, mod, lines)
        for i, (mod, _value, lines) in enumerate(module_lines(prompt, picks, runtime))
        if SLOT_OF[mod.group] in named
    ]
    rank: dict[str, int] = {}
    order = []
    for i, mod, lines in found:
        slot = SLOT_OF[mod.group]
        rank[slot] = rank.get(slot, -1) + 1
        order.append((rank[slot], i, mod, lines))
    chosen = sorted(sorted(order)[:MAX_MODULES], key=lambda t: t[1])
    taken: dict[int, list[str]] = {}
    for _rank, _i, mod, lines in chosen:
        if budget <= 0:
            break
        keep = lines[: min(MAX_LINES, budget)]
        budget -= len(keep)
        slot = SLOT_OF[mod.group]
        where = next(i for i, (_, names) in enumerate(slots) if slot in names)
        taken.setdefault(where, []).extend(keep)
    out, last = [], 0
    for i, (m, _) in enumerate(slots):
        out.append(text[last : m.start()])
        out.extend(f"   - {line}\n" for line in taken.get(i, []))
        last = m.end()
    out.append(text[last:])
    return "".join(out)
