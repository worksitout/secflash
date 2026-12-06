"""Three file readers of the code scan added together (2026-11-27), run one after another: AI
model files that run code when loaded (code_models, picklescan), CI pipelines beyond GitHub
(code_pipelines, poutine) and MCP tool text (code_mcp_text, YARA-X with Cisco's rules). Each
reads files and runs nothing from them; each says in the scanners list what it did, and keeps its
old issues open when it didn't run or didn't read a file.
Uses: worker.jobs.code_models, worker.jobs.code_pipelines, worker.jobs.code_mcp_text.
Used by: worker.jobs.code_scan.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from core.findings import FindingIn
from worker.jobs import code_mcp_text, code_models, code_pipelines


class _Part(Protocol):
    findings: list[FindingIn]
    status: str
    unread: set[str]

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool: ...


@dataclass
class MoreScan:
    parts: dict[str, _Part] = field(default_factory=dict)

    @property
    def findings(self) -> list[FindingIn]:
        return [f for part in self.parts.values() for f in part.findings]

    @property
    def scanners(self) -> dict[str, str]:
        return {name: part.status for name, part in self.parts.items()}

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        return any(part.keep_open(check_id, evidence) for part in self.parts.values())

    def unread(self) -> dict[str, int]:
        """Per reader, how many files it left out or couldn't read, for the scan's notes
        (core.scan_notes, like code_text's)."""
        return {name: len(part.unread) for name, part in self.parts.items() if part.unread}


def scan(
    root: Path, repo: str, sha: str, include: list[str], exclude: list[str], work: Path
) -> MoreScan:
    return MoreScan(
        {
            "model files": code_models.scan(root, repo, sha, include, exclude, work),
            "ci pipelines": code_pipelines.scan(root, repo, sha, include, exclude, work),
            "mcp tool text": code_mcp_text.scan(root, repo, sha, include, exclude, work),
        }
    )
