"""An issue's body and comments as HTML for the trackers that take HTML: Plane (description_html,
comment_html) and Asana (html_notes). Built from the same blocks as the Markdown and Jira bodies
(worker.jobs.github_issue_text), with every piece of text escaped, so nothing from a scanned site
is ever markup. Asana takes a small set of tags inside one <body> and refuses anything else
(https://developers.asana.com/docs/rich-text): headings there are <strong> lines.

Uses: html, worker.jobs.github_issue_text. Used by: worker.jobs.trackers (plane, asana).
"""

from html import escape
from typing import Any

from worker.jobs import github_issue_text as text
from worker.jobs.github_issue_text import Block


def _plane(b: Block) -> str:
    t = escape(b.text)
    if b.kind == "h":
        return f"<h3>{t}</h3>"
    if b.kind == "mono":
        return f"<p><code>{t}</code></p>"
    if b.kind == "ol":
        return "<ol>" + "".join(f"<li><p>{escape(i)}</p></li>" for i in b.items if i) + "</ol>"
    if b.kind == "code":
        return f"<pre><code>{t}</code></pre>"
    if b.kind == "link":
        return f'<p><a href="{escape(b.href)}">{t}</a></p>'
    return f"<p>{t}</p>"


def _asana(b: Block) -> str:
    t = escape(b.text)
    if b.kind == "h":
        return f"<strong>{t}</strong>"
    if b.kind == "mono":
        return f"<code>{t}</code>"
    if b.kind == "ol":
        return "<ol>" + "".join(f"<li>{escape(i)}</li>" for i in b.items if i) + "</ol>"
    if b.kind == "code":
        return f"<pre>{t}</pre>"
    if b.kind == "link":
        return f'<a href="{escape(b.href)}">{t}</a>'
    return t


def plane_body(f: Any, app: Any, base: str) -> str:
    return "".join(_plane(b) for b in text.issue_blocks(f, app, base))


def plane_note(comment: str) -> str:
    return f"<p>{escape(comment)}</p>"


def asana_body(f: Any, app: Any, base: str) -> str:
    return "<body>" + "\n\n".join(_asana(b) for b in text.issue_blocks(f, app, base)) + "</body>"
