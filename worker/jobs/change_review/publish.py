"""Says a review's result on the pull request, through GitHub's API (the pinned client of
app.services.github): the one summary comment, updated in place; comments on the changed lines, at
most MAX_INLINE and never the same place twice; and a commit status on the head commit. Each write
is tried on its own, so a token that may not write one of them still gets the others. Nothing here
raises: what couldn't be written is returned in plain words, with the permission it needs.

Uses: httpx, app.services.github (client, GitHubError), worker.jobs.github_issues (rate_limited,
RateLimited), worker.jobs.github_issue_text (public_base), .text. Used by:
worker.jobs.change_review.run.
"""

from typing import Any

import httpx

from app.services.github import GitHubError, client
from worker.jobs.change_review import text
from worker.jobs.github_issue_text import public_base
from worker.jobs.github_issues import RateLimited, rate_limited
from worker.jobs.http_errors import http_error_text

MAX_INLINE = 10
STATUSES = "Commit statuses"
PULLS = "Pull requests"
SLOW_DOWN = "GitHub asked SecFlash to slow down, so not everything was written."


class CantWrite(GitHubError):
    """The token isn't allowed this write."""


def cant_write_text(needs: list[str]) -> str:
    return (
        f"The GitHub token can't write to pull requests. It needs {' and '.join(needs)} set to "
        "Read and write (Integrations → GitHub). The review still shows here."
    )


def _call(
    c: httpx.Client, method: str, path: str, body: dict[str, Any], what: str
) -> httpx.Response:
    try:
        r = c.request(method, path, json=body)
    except httpx.HTTPError as exc:
        raise GitHubError(f"Could not reach GitHub ({http_error_text(exc)}).") from exc
    if rate_limited(r):
        raise RateLimited(SLOW_DOWN)
    if r.status_code == 403:
        raise CantWrite(what)
    if r.status_code == 401:
        raise GitHubError("GitHub says the token isn't valid or has expired. Make a new one.")
    return r


def _refused(r: httpx.Response, what: str) -> GitHubError:
    return GitHubError(f"GitHub answered {r.status_code} when {what}.")


def set_status(
    c: httpx.Client, repo: str, sha: str, state: str, description: str, base: str = ""
) -> None:
    body = {"state": state, "context": text.CONTEXT, "description": description}
    if base:
        body["target_url"] = f"{base}/monitoring/repo-updates"
    r = _call(c, "POST", f"/repos/{repo}/statuses/{sha}", body, STATUSES)
    if r.status_code != 201:
        raise _refused(r, "setting the commit status")


def _comment(c: httpx.Client, repo: str, number: int, old: int | None, body: str) -> int:
    """Update the summary comment, or write it when there is none (or it was deleted)."""
    if old is not None:
        r = _call(c, "PATCH", f"/repos/{repo}/issues/comments/{old}", {"body": body}, PULLS)
        if r.status_code == 200:
            return old
        if r.status_code != 404:
            raise _refused(r, "updating the summary comment")
    r = _call(c, "POST", f"/repos/{repo}/issues/{number}/comments", {"body": body}, PULLS)
    if r.status_code != 201:
        raise _refused(r, "writing the summary comment")
    return int(r.json()["id"])


def place(item: dict[str, Any]) -> str:
    """What makes a line comment the same one on a later push."""
    return f"{item['file']}:{item['line']}:{item['check_id']}"


def _line_comments(
    c: httpx.Client, repo: str, number: int, sha: str, items: list[dict[str, Any]]
) -> None:
    n = len(items)
    body = {
        "commit_id": sha,
        "event": "COMMENT",
        "body": f"SecFlash: {n} place{'s' if n != 1 else ''} on changed lines.",
        "comments": [
            {"path": i["file"], "line": i["line"], "side": "RIGHT", "body": text.line_comment(i)}
            for i in items
        ],
    }
    r = _call(c, "POST", f"/repos/{repo}/pulls/{number}/reviews", body, PULLS)
    if r.status_code != 200:
        raise _refused(r, "commenting on the changed lines")


def publish(
    tok: str,
    repo: str,
    number: int,
    sha: str,
    result: dict[str, Any],
    verdict: str,
    floor: str,
    comment_id: int | None,
    already: set[str],
) -> dict[str, Any]:
    """Write the review to the pull request. already: the places earlier reviews of this pull
    request commented on. Returns what was written: comment_id, inline (the places commented on
    now), status, and error (plain words, "" when everything went through)."""
    base = public_base()
    out: dict[str, Any] = {"comment_id": comment_id, "inline": [], "status": False, "error": ""}
    needs: list[str] = []
    errors: list[str] = []
    inline = [i for i in result["items"] if i["in_diff"] and place(i) not in already][:MAX_INLINE]
    with client(tok) as c:

        def attempt(write: Any) -> bool:
            try:
                write()
            except CantWrite as exc:
                if str(exc) not in needs:
                    needs.append(str(exc))
            except GitHubError as exc:
                errors.append(str(exc))
                return not isinstance(exc, RateLimited)
            return True

        def summary() -> None:
            body = text.summary(repo, sha, result, verdict, floor, base)
            out["comment_id"] = _comment(c, repo, number, comment_id, body)

        def lines() -> None:
            if inline:
                _line_comments(c, repo, number, sha, inline)
                out["inline"] = [place(i) for i in inline]

        def status() -> None:
            state = "failure" if verdict == "fail" else "success"
            set_status(c, repo, sha, state, text.status_line(result, verdict), base)
            out["status"] = True

        # A rate limit stops the rest: they would only be refused too.
        for write in (summary, lines, status):
            if not attempt(write):
                break
    if needs:
        errors.insert(0, cant_write_text(needs))
    out["error"] = " ".join(dict.fromkeys(errors))
    return out


def announce(tok: str, repo: str, sha: str, state: str, description: str) -> None:
    """A status with no review behind it yet ("pending") or at all ("error"). Best effort: a
    token that can't write statuses is reported by publish, not here."""
    try:
        with client(tok) as c:
            set_status(c, repo, sha, state, description, public_base())
    except GitHubError:
        pass
