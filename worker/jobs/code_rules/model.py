"""The shape every code rule reports in: one place in one file. Kept apart so the SQL, browser-key
and route modules and the scan that files their places don't import each other.
Uses: core.findings. Used by: worker.jobs.code_rules and its modules.
"""

from dataclasses import dataclass

from core.findings import Severity


@dataclass(frozen=True)
class Place:
    kind: str  # the end of the check_id: rls_off, no_auth...
    file: str  # repo-relative, forward slashes
    line: int  # 1-based; 0 when unknown
    what: str  # plain words naming the table, route or variable; never code
    severity: Severity = Severity.medium
