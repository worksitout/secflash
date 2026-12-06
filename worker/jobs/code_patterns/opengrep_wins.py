"""Where Opengrep read a Java or Kotlin file, its rules decide the kinds both readers have there
(SQL, commands, outgoing URLs, file paths, HTML, redirects, object loaders): our own Java line
rules' hits of those kinds in that file are dropped. Opengrep follows the value, so a place it
traced keeps its flow and is reported once, and a place it saw checked, parsed as a number or
never coming from the request stays quiet (on OWASP Benchmark's sample the line rules' places
Opengrep left out were 33 false alarms and no real one). A file Opengrep did not read keeps its line
hits, so a missing or failed Opengrep loses nothing.
Uses: .prefilter (worth_reading), .tools (Hit). Used by: worker.jobs.code_patterns (scan).
"""

from pathlib import Path

from worker.jobs.code_patterns.prefilter import worth_reading
from worker.jobs.code_patterns.tools import Hit

ENDINGS = (".java", ".kt")
# Our own line rules (own_jvm.py) whose kind a java-* / kt-* Opengrep rule follows.
DEFERS = frozenset(
    f"own-java-{kind}"
    for kind in ("sql", "shell", "ssrf", "path", "xss", "redirect", "deserialize")
)


def read_by_opengrep(root: Path, handed: list[str], unread: set[str]) -> set[str]:
    """The Java and Kotlin files among those handed to Opengrep that it read: the ones the
    prefilter passed on (opengrep_run picks the same way), less the ones it could not read."""
    jvm = [rel for rel in handed if rel.endswith(ENDINGS)]
    return set(worth_reading(root, jvm)) - unread if jvm else set()


def traced_wins(hits: list[Hit], read: set[str]) -> list[Hit]:
    """The hits without our line rules' ones of a kind Opengrep decided in a file it read."""
    return [h for h in hits if not (h.tool == "sfrules" and h.rule in DEFERS and h.file in read)]
