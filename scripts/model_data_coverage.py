"""Prints, as Markdown, how much of the library call lists (worker/data/models) our own rules
already name: per language and weakness, the entries, and how many have their call's name in the
Opengrep rule of that weakness, in our line rules, or in the prefilter's words; then the calls no
rule names, by library. A name match is by the word alone, so the "named" numbers are a ceiling.
Uses: worker.model_data, worker.jobs.code_patterns.prefilter, the rule files (read as text).
Used by: the owner: python -I scripts/model_data_coverage.py > coverage-tables.md
"""

import importlib.util
import re
import sys
from collections import Counter
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))  # this tree's worker, not an installed copy

from worker import model_data  # noqa: E402

RULES = APP / "infra" / "code-patterns" / "opengrep"
OWN = APP / "worker" / "jobs" / "code_patterns"
# The prefilter by its path: importing worker.jobs pulls in the database layer, which a plain
# python -I run doesn't have.
_spec = importlib.util.spec_from_file_location("prefilter", OWN / "prefilter.py")
assert _spec and _spec.loader  # noqa: S101
prefilter = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prefilter)
WORD = re.compile(r"[A-Za-z_$][\w$]*")
# data file -> the prefix of its Opengrep rules, and the line-rule files that read the language.
OPENGREP = {"python": "py", "javascript": "js", "ruby": "rb"}
JVM = {"own_jvm.py", "own_jvm_words.py"}
DOTNET = {"own_dotnet.py", "own_dotnet_built.py", "own_dotnet_read.py", "own_razor.py"}
LINE_RULES = {
    "python": lambda name: name not in JVM | DOTNET,
    "javascript": lambda name: name not in JVM | DOTNET,
    "ruby": lambda name: name not in JVM | DOTNET,
    "java": lambda name: name in JVM or name == "own_follow.py",
    "csharp": lambda name: name in DOTNET,
    "go": lambda name: False,  # gosec carries its own lists; refine_go.py only re-reads its hits
    "rust": lambda name: False,  # not read by any tool yet
}
# Our weakness -> the flows in an Opengrep rule's file name (sf-py-<flow>) that look for it; the
# rest go by their own name. Pysa files os.system and eval under one kind, which we call code.
FLOWS = {"code": ("code", "shell")}


def _words(text: str) -> set[str]:
    return set(WORD.findall(text))


def _section(text: str, key: str) -> str:
    """The lines under one `pattern-...:` key of a rule file, comments left out."""
    out: list[str] = []
    inside = False
    for line in text.splitlines():
        top = re.match(r"    (pattern-[\w-]+|options|message|severity|languages|mode):", line)
        if top:
            inside = top.group(1) == key
            continue
        if inside and not line.lstrip().startswith("#"):
            out.append(line)
    return "\n".join(out)


def rule_words(lang: str) -> tuple[dict[str, set[str]], set[str]]:
    """(the sink words of each flow's Opengrep rule, the source words of all of them)."""
    sinks: dict[str, set[str]] = {}
    sources: set[str] = set()
    prefix = OPENGREP.get(lang)
    if prefix is None:
        return sinks, sources
    for file in sorted(RULES.glob(f"{prefix}-*.yaml")):
        text = file.read_text(encoding="utf-8")
        sinks[file.stem.split("-", 1)[1]] = _words(_section(text, "pattern-sinks"))
        sources |= _words(_section(text, "pattern-sources"))
    return sinks, sources


def line_rule_words(lang: str) -> set[str]:
    wanted = LINE_RULES[lang]
    found: set[str] = set()
    for file in sorted(OWN.glob("own*.py")):
        if wanted(file.name):
            found |= _words(file.read_text(encoding="utf-8"))
    return found


def prefilter_words(lang: str) -> tuple[dict[str, set[str]], set[str]]:
    """(the prefilter's sink words per flow, its source words) for a language."""
    key = "js" if lang == "javascript" else lang
    prefix = prefilter.PREFIXES.get(key)
    if prefix is None:
        return {}, set()
    sinks = {
        rule.split("-", 2)[2]: {w for need in needs for w in need[0].split("|") if w}
        for rule, needs in prefilter.SINKS.items()
        if rule.startswith(f"sf-{prefix}-")
    }
    sources = {w for need in prefilter.SOURCES[key] for w in need[0].split("|") if w}
    return sinks, sources


def _named(entry: model_data.Entry, words: set[str]) -> bool:
    # Query<T> in C# is the word Query in a rule.
    return any(name.split("<")[0] in words for name in entry.names)


def main() -> int:
    for lang in ("python", "javascript", "go", "java", "csharp", "rust", "ruby"):
        rule_sinks, rule_sources = rule_words(lang)
        pre_sinks, pre_sources = prefilter_words(lang)
        own = line_rule_words(lang)
        print(f"\n### {lang}\n")
        print("| Weakness | Entries | Calls | In its Opengrep rule | In line rules | In prefilter "
              "| Named by any | Named by none |")  # fmt: skip
        print("|---|---|---|---|---|---|---|---|")
        missing: dict[str, list[model_data.Entry]] = {}
        groups = [("request input", model_data.sources(lang), rule_sources, pre_sources)]
        for kind in model_data.KINDS:
            flows = FLOWS.get(kind, (kind,))
            groups.append(
                (
                    kind,
                    model_data.sinks(lang, kind),
                    set().union(*(rule_sinks.get(flow, set()) for flow in flows)),
                    set().union(*(pre_sinks.get(flow, set()) for flow in flows)),
                )
            )
        for label, found, in_rule, in_pre in groups:
            if not found:
                continue
            calls = {(e.package, e.type, e.member) for e in found}
            hits = [(_named(e, in_rule), _named(e, own), _named(e, in_pre)) for e in found]
            none = [e for e, hit in zip(found, hits, strict=True) if not any(hit)]
            missing[label] = none
            print(
                f"| {label} | {len(found)} | {len(calls)} | {sum(h[0] for h in hits)} "
                f"| {sum(h[1] for h in hits)} | {sum(h[2] for h in hits)} "
                f"| {len(found) - len(none)} | {len(none)} |"
            )
        print(f"\nNamed by none, by library ({lang}):\n")
        for label, none in missing.items():
            if not none:
                continue
            by_package = Counter(model_data.packages(lang, e)[0] for e in none)
            print(
                f"- **{label}**: " + ", ".join(f"{p} ({n})" for p, n in by_package.most_common(14))
            )
            names: dict[str, set[str]] = {}
            for e in none:
                names.setdefault(model_data.packages(lang, e)[0], set()).update(e.names)
            for package, _ in by_package.most_common(6):
                shown = sorted(names[package])
                more = f" and {len(shown) - 12} more" if len(shown) > 12 else ""
                print(f"  - {package}: `{'`, `'.join(shown[:12])}`{more}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
