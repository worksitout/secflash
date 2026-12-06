"""The places an app's code repo can live (GitHub, GitLab, Bitbucket Cloud) and what differs
between them that isn't an API call: the name, the web address, how a repo is written, the link
to a repo, a file or a line in it, and the check of a self-hosted GitLab address a person typed.
Scanners write GitHub-shaped file links; `rehost` turns them into another host's shape in one
place, so no scanner needs to know where the code came from.

The GitLab address is user-controlled input: it is checked here the way a scan target is
(core.targets: https only, no internal names, no private or local addresses), and every request
to it goes through the guard again (app.services.repo_http).

Uses: core.targets. Used by: app.services (repo_hosts, repo_http, gitlab, bitbucket, settings),
app.services.app_update, app.schemas.apps, worker.jobs (code_archive, code_scan).
"""

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

from core.targets import TargetBlocked, check_url, check_url_resolved

GITHUB = "github"
GITLAB = "gitlab"
BITBUCKET = "bitbucket"
KEYS = (GITHUB, GITLAB, BITBUCKET)
GITLAB_COM = "https://gitlab.com"
MAX_REPO_CHARS = 201  # apps.repo

_PART = r"[A-Za-z0-9_.-]{1,100}"
# owner/name on GitHub and Bitbucket (workspace/repo); GitLab projects can sit in subgroups.
_TWO = re.compile(rf"^{_PART}/{_PART}$")
_NESTED = re.compile(rf"^{_PART}(?:/{_PART}){{1,20}}$")
_GITHUB_ANCHOR = re.compile(r"^L(\d+)(?:-L(\d+))?$")


class RepoError(Exception):
    """A plain sentence for the person: what went wrong with a repo host. Never holds a key."""


class RepoHostInvalid(ValueError):
    """Says what a typed GitLab address or repo has to look like."""


@dataclass(frozen=True)
class RepoHost:
    key: str  # github, gitlab or bitbucket
    name: str  # GitHub, GitLab or Bitbucket: what labels and messages say
    web: str  # https://github.com; for GitLab the saved address. No trailing slash.
    example: str  # how a repo is written, for error messages

    def clean(self, raw: str) -> str:
        """A repo as this host writes it (owner/name, group/subgroup/project), from that or a
        link to it; RepoHostInvalid when it isn't one."""
        repo = raw.strip().removeprefix(self.web + "/").strip("/").removesuffix(".git")
        ok = (_NESTED if self.key == GITLAB else _TWO).match(repo)
        if not ok or len(repo) > MAX_REPO_CHARS or any(p in (".", "..") for p in repo.split("/")):
            raise RepoHostInvalid(f"Write the repo as {self.example}.")
        return repo

    def repo_url(self, repo: str) -> str:
        return f"{self.web}/{repo}"

    def blob_base(self, repo: str, ref: str) -> str:
        """What a link to a file at `ref` starts with; the file's path follows."""
        middle = {GITLAB: "-/blob", BITBUCKET: "src"}.get(self.key, "blob")
        return f"{self.web}/{repo}/{middle}/{ref}/"

    def anchor(self, first: int, last: int | None = None) -> str:
        """The part after # that marks a line, or the lines first to last."""
        if self.key == BITBUCKET:
            return f"lines-{first}" + (f":{last}" if last else "")
        if self.key == GITLAB:
            return f"L{first}" + (f"-{last}" if last else "")
        return f"L{first}" + (f"-L{last}" if last else "")

    def blob_url(self, repo: str, ref: str, path: str, line: int | None = None) -> str:
        url = self.blob_base(repo, ref) + quote(path)
        return f"{url}#{self.anchor(line)}" if line else url


_GITHUB = RepoHost(GITHUB, "GitHub", "https://github.com", "owner/name")


def host(key: str | None, gitlab_web: str = "") -> RepoHost:
    """The host for an app's repo_host; anything unknown is GitHub, as before hosts existed."""
    if key == GITLAB:
        return RepoHost(GITLAB, "GitLab", gitlab_web or GITLAB_COM, "group/project")
    if key == BITBUCKET:
        return RepoHost(BITBUCKET, "Bitbucket", "https://bitbucket.org", "workspace/repo")
    return _GITHUB


def clean_gitlab_url(value: str, *, resolve: bool = False) -> str:
    """A self-hosted GitLab address a person typed, as https://host[:port][/path] with no
    trailing slash; RepoHostInvalid when it isn't one or the SSRF guard refuses it. The saved
    token is sent there, so: https only, no login part, no query; the host goes through the same
    checks as a scan target (resolve=True also looks it up and refuses private addresses)."""
    raw = value.strip().rstrip("/")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise RepoHostInvalid("The GitLab address looks like https://gitlab.example.com.") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise RepoHostInvalid("The GitLab address starts with https://.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise RepoHostInvalid("The GitLab address is only the address: no login, ? or # part.")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)*", parts.path) or ".." in parts.path:
        raise RepoHostInvalid("The GitLab address looks like https://gitlab.example.com.")
    ports = [port] if port else []
    try:
        if resolve:
            check_url_resolved(raw, ports)
        else:
            check_url(raw, ports)
    except TargetBlocked as exc:
        raise RepoHostInvalid(
            f"That GitLab address can't be used: {exc}. SecFlash only reaches public addresses."
        ) from exc
    netloc = parts.hostname.lower() + (f":{port}" if port and port != 443 else "")
    return f"https://{netloc}{parts.path}"


def _github_link(value: str, prefix: str, to: RepoHost, base: str) -> str:
    rest, _, frag = value[len(prefix) :].partition("#")
    m = _GITHUB_ANCHOR.match(frag)
    if m:
        frag = to.anchor(int(m.group(1)), int(m.group(2)) if m.group(2) else None)
    return base + rest + (f"#{frag}" if frag else "")


def rehost(value: Any, repo: str, to: RepoHost) -> Any:
    """`value` (a finding's evidence) with every GitHub-shaped link into `repo`'s files turned
    into `to`'s shape: https://github.com/{repo}/blob/{ref}/{path}#L3 becomes GitLab's
    /-/blob/{ref}/{path}#L3 or Bitbucket's /src/{ref}/{path}#lines-3. Everything else is kept."""
    if to.key == GITHUB:
        return value
    prefix = f"https://github.com/{repo}/blob/"
    base = f"{to.web}/{repo}/" + ("-/blob/" if to.key == GITLAB else "src/")

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            return _github_link(v, prefix, to, base) if v.startswith(prefix) else v
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    return walk(value)
