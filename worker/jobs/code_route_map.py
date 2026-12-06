"""The code scan's route map, for the Routes tab of Inventory: every route the code declares (OWASP
Noir, worker.jobs.code_noir) and the operations the repo's OpenAPI file lists
(worker.jobs.code_openapi), kept in the scan's result. Which of them the scans reached is worked
out when the page asks (app.services.inventory_routes), from the newest results. Routes outside
the app's repo scope are left out. Never a finding; a problem here never fails the code scan.
Uses: worker.jobs.code_noir, worker.jobs.code_openapi, core.repo_scope.
Used by: worker.jobs.code_scan, tests.
"""

from pathlib import Path
from typing import Any

from core.repo_scope import path_in_scope
from worker.jobs import code_noir, code_openapi


def scan(
    root: Path, work: Path, include: list[str], exclude: list[str]
) -> tuple[dict[str, Any] | None, str]:
    """{"routes", "routes_left_out", "capped", "openapi"} and the note for the scanners list.
    None when Noir didn't run: the Routes tab then keeps no row rather than a wrong one."""
    found, note = code_noir.run(root, work)
    if found is None:
        return None, note
    kept = [r for r in found["routes"] if path_in_scope(r["file"], include, exclude)]
    try:
        openapi = code_openapi.read(root, include, exclude)
    except (OSError, RecursionError):
        openapi = None
    if openapi:
        note += f"; API description: {', '.join(openapi['files'][:3])}"
    return {**found, "routes": kept, "openapi": openapi}, note
