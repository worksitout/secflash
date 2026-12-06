"""What a check does when the site's firewall answered instead of the site: it saves a result that
says so (and nothing else), reports no finding and no pass, keeps every older issue of that check
open and notes the block on the scan. Also asks one address and says whether the answer is a
firewall's (first_block), for the checks that make plain requests.
Uses: core.host_block, app.services.check_results, worker.jobs (save, host_blocks, base).
Used by: worker.jobs (page_visit, js_checks, security.cors, re_exposure.static, re_exposure.probe).
"""

from typing import Any

import httpx

from app.services.check_results import BLOCKED
from core.bounded_read import read_capped
from core.host_block import HostBlock, detect_block
from core.targets import TargetBlocked
from worker.jobs.base import JobContext
from worker.jobs.host_blocks import note_block, who
from worker.jobs.save import save

BODY_BYTES = 8192  # as much of a body as the detector reads


def as_data(block: HostBlock, url: str, status: int | None) -> dict[str, Any]:
    """The block as it is stored: who, how, the proof, where and the status. No page content."""
    return {**block.as_dict(), "url": url[:500], "status": status}


def _named(block: dict[str, Any]) -> HostBlock:
    return HostBlock(
        str(block.get("vendor", "")), str(block.get("kind", "")), str(block.get("evidence", ""))
    )


def sentence(block: dict[str, Any]) -> str:
    """'Vercel's firewall blocked the visit (x-vercel-mitigated: challenge)'."""
    return f"{who(_named(block))} blocked the visit ({block.get('evidence', '')})"


def save_blocked(ctx: JobContext, source: str, block: dict[str, Any]) -> None:
    """Couldn't check: nothing found, nothing passed, nothing closed."""
    note_block(ctx, _named(block), source)
    stored = {k: block.get(k) for k in ("vendor", "kind", "evidence", "url", "status")}
    save(ctx, source, [], {BLOCKED: stored}, keep_open=lambda f: True)


def first_block(client: httpx.Client, url: str) -> dict[str, Any] | None:
    """One GET of an address; the block when a firewall answered it, else None (an address that
    doesn't answer is not a block)."""
    try:
        with client.stream("GET", url) as r:
            body = read_capped(r, BODY_BYTES)
            block = detect_block(r.status_code, r.headers, body)
            status = r.status_code
    except (httpx.HTTPError, TargetBlocked):
        return None
    return as_data(block, url, status) if block is not None else None
