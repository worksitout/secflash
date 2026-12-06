"""Files the dashboard downloads: the Issues list and the Logs (with the page's filters) as CSV or
JSON, and one report (JSON, CSV or Markdown, written by the MCP export, app.mcptools.export).
CSV cells that look like a spreadsheet formula are defused the same way the MCP export does; list
values (an issue's OWASP categories, CWEs and NIST controls) become one space-separated cell.

Uses: app.mcptools.export, fastapi. Used by: app.routes.issues, app.routes.events,
app.routes.reports.
"""

import csv
import io
import json
from collections.abc import Iterable
from typing import Any, Literal

from fastapi import Response

from app.db import utcnow
from app.mcptools.export import _cell as safe_cell

ListFormat = Literal["csv", "json"]
# The most rows one download holds (newest or worst first, like the page).
EXPORT_MAX = 10_000

ISSUE_COLUMNS = [
    "id",
    "code",
    "owasp",
    "cwe",
    "nist",
    "severity",
    "confidence",
    "category",
    "status",
    "app_id",
    "app_name",
    "title",
    "location",
    "lines",  # a code finding's places, "file:line" each (core.secret_places.file_lines)
    "first_seen",
    "last_seen",
    "fixed_at",
    "fix",
    "assignee_name",
    "snoozed_until",
]
EVENT_COLUMNS = ["id", "at", "kind", "actor", "user_name", "app_id", "app_name", "message"]

MEDIA = {
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "markdown": "text/markdown; charset=utf-8",
}
EXT = {"csv": "csv", "json": "json", "markdown": "md"}
# Shown in the OpenAPI docs for the download endpoints.
FILE_RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {"content": {"text/csv": {}, "application/json": {}}, "description": "The file."}
}


def rows_csv(rows: Iterable[dict[str, Any]], columns: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    w.writeheader()
    for row in rows:
        w.writerow({k: safe_cell(list_cell(row.get(k))) for k in columns})
    return buf.getvalue()


def list_cell(v: Any) -> Any:
    """A list (OWASP ids, CWE numbers) as one cell: "A02 A05"."""
    return " ".join(str(x) for x in v) if isinstance(v, list) else v


def list_file(rows: list[dict[str, Any]], columns: list[str], fmt: str, name: str) -> Response:
    """A list as a download named secflash-<name>-<date>.<ext>."""
    content = rows_csv(rows, columns) if fmt == "csv" else json.dumps(rows, indent=2)
    stamp = utcnow().strftime("%Y%m%d-%H%M")
    return file_response(content, f"secflash-{name}-{stamp}.{EXT[fmt]}", fmt)


def file_response(content: str, filename: str, fmt: str) -> Response:
    """A download: attachment with its file name, never cached (it can hold private findings)."""
    safe = "".join(ch for ch in filename if ch.isalnum() or ch in "-_.") or "secflash-export"
    return Response(
        content=content,
        media_type=MEDIA[fmt],
        headers={
            "Content-Disposition": f'attachment; filename="{safe}"',
            "Cache-Control": "no-store",
        },
    )
