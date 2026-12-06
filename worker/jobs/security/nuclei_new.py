"""Which templates are new in the installed nuclei-templates release, and the Nuclei command that
runs just those. Nuclei's own `-nt` flag can't be used: it appends the `.new-additions` list to
`-t` instead of replacing it, so next to the templates folder it would run every template. So we
read `.new-additions` (one path per line, written by the release) ourselves, keep only the
templates the exposed-files run could run (an allowed tag, no excluded tag, Nuclei's own rule),
and pass them to `-t` one by one (nuclei.new_command). Nuclei still applies the tag lists on top.
Uses: worker.jobs.security.nuclei, hashlib.
Used by: worker.jobs.nuclei_release.
"""

import hashlib
import re
from pathlib import Path

from worker.jobs.security.nuclei import ALLOWED, EXCLUDED, read_tags

NEW_FILE = ".new-additions"
_TAGS = re.compile(r"^\s{2}tags:\s*(.+)$", re.MULTILINE)


def _listed(templates_dir: str) -> list[str]:
    path = Path(templates_dir) / NEW_FILE
    return path.read_text(encoding="utf-8").split() if path.is_file() else []


def release_id(templates_dir: str) -> str:
    """A short fingerprint of the release's new-additions list; empty when there is none. A newer
    release has a different list, so a changed id means a new release."""
    listed = _listed(templates_dir)
    return hashlib.sha256("\n".join(listed).encode()).hexdigest()[:12] if listed else ""


def _tags_of(path: Path) -> set[str]:
    match = _TAGS.search(path.read_text(encoding="utf-8", errors="replace"))
    return {t.strip() for t in match.group(1).split(",")} if match else set()


def new_templates(templates_dir: str) -> list[str]:
    """The new templates the exposed-files run's tag lists let through, as absolute paths. A
    template whose tags can't be read is left out: not knowing is not a pass."""
    root = Path(templates_dir).resolve()
    allowed = set(read_tags(ALLOWED).split(","))
    refused = set(read_tags(EXCLUDED).split(","))
    out = []
    for name in _listed(templates_dir):
        path = (root / name).resolve()
        # Only yaml files inside the templates folder; a comma would split the -t argument.
        if root not in path.parents or path.suffix != ".yaml" or "," in str(path):
            continue
        if not path.is_file():
            continue
        tags = _tags_of(path)
        if tags & allowed and not tags & refused:
            out.append(str(path))
    return sorted(out)
