"""Reads a Dockerfile as text: its build stages (the image each starts from, with ARG defaults
filled in, and which stage ships), then five checks: a base image with no fixed version, a
container that runs as root, a key set with ENV or ARG, a file downloaded with ADD, and no
health check. Root and the health check are about the stage that runs the app (target): not a
stage that is only built from, not a file that only builds a package or a compiler image
(purpose), and not a template. Nothing is built or pulled here. A found key's value is never kept.
Uses: shlex, worker.jobs.code_agents.checks (named_secret), worker.jobs.security.gitleaks,
.model. Used by: worker.jobs.cloud_setup, tests/test_cloud_setup_containers.py.
"""

import re
import shlex
from dataclasses import dataclass, field

from worker.jobs.cloud_setup.model import Place
from worker.jobs.code_agents.checks import named_secret
from worker.jobs.security import gitleaks

UNPINNED, ROOT, SECRET, ADD_URL, NO_HEALTHCHECK = (
    "base_unpinned",
    "root",
    "secret",
    "add_url",
    "no_healthcheck",
)
_NAME = re.compile(r"(?i)^(dockerfile|containerfile)(\.[\w-]+)?$|.+\.dockerfile$")
# Dockerfile.prod is one; notes and ignore files beside it aren't.
_NOT_ONE = (".md", ".txt", ".dockerignore", ".json", ".yml", ".yaml", ".sh", ".bak", ".orig")
# A template the real Dockerfiles are rendered from: its FROM lines hold template syntax.
_TEMPLATE = (".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".template", ".erb", ".mustache", ".in")
_VAR = re.compile(r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)")
_HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?")
_ROOT_USERS = {"root", "0"}
# A base image whose name or tag says it doesn't run as root (distroless :nonroot and the like).
_NONROOT = re.compile(r"(?i)non-?root|rootless|unprivileged")
# Stage names that say "this is the one that ships" and "this one is for development".
_SHIP_NAMES = {"release", "prod", "production", "runtime", "runner", "final"}
_DEV_NAME = re.compile(r"(?i)(?:^|[-_.])(?:dev|development|test|tests|testing|debug|ci|lint|e2e)")
BUILD, BASE = "build", "base"
_BUILD_PROGRAM = re.compile(r"^(?:build|compile|rpmbuild|dpkg-buildpackage|debuild)(?:[-_]|$)")
_WRAPPERS = {"sh", "bash", "dash", "ash", "-c", "--", "exec", "env", "tini", "dumb-init"}
_PACKAGING = re.compile(
    r"\b(?:rpm-build|rpmbuild|rpmdevtools|devscripts|debhelper|dh-make|dpkg-buildpackage)\b"
)
_BUILD_FILE = re.compile(r"(?i)(?:^|[-_.])(?:builder|build)(?:[-_.]|$)")
_BASE_FILE = re.compile(r"(?i)(?:^|[-_.])base(?:[-_.]|$)")


def is_dockerfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return bool(_NAME.match(name)) and not name.lower().endswith((*_NOT_ONE, *_TEMPLATE))


@dataclass
class Stage:
    line: int
    image: str  # as written, ARG defaults filled in; "" when a variable has no default
    raw: str  # as written
    name: str = ""  # FROM ... AS name
    parent: int | None = None  # the earlier stage it starts from, when it names one
    user: str | None = None  # the last USER in this stage
    healthcheck: bool | None = None  # the last HEALTHCHECK (False for NONE)
    program: str = ""  # the last ENTRYPOINT of this stage, else its last CMD, as written
    runs: str = ""  # its RUN lines, joined


@dataclass
class Dockerfile:
    stages: list[Stage] = field(default_factory=list)
    settings: list[tuple[int, int, str, str]] = field(default_factory=list)  # ENV and ARG values
    adds: list[tuple[int, str]] = field(default_factory=list)  # (line, address) without checksum

    def chain(self, at: int | None = None) -> list[Stage]:
        """A stage (the last one unless told) and the stages it is built on, newest first."""
        out: list[Stage] = []
        if at is None:
            at = len(self.stages) - 1 if self.stages else None
        while at is not None and len(out) <= len(self.stages):
            out.append(self.stages[at])
            at = self.stages[at].parent
        return out

    def stage_at(self, line: int) -> int | None:
        """Which stage a line of the file is in; None for a line before the first FROM."""
        found = None
        for i, stage in enumerate(self.stages):
            if stage.line <= line:
                found = i
        return found


def _instructions(text: str) -> list[tuple[int, int, str, str]]:
    """(first line, last line, INSTRUCTION, the rest) with continuation lines joined. Comments
    and the bodies of here-documents are left out."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        parts: list[str] = []
        while i < len(lines):
            line = lines[i].rstrip()
            i += 1
            if line.lstrip().startswith("#"):
                if parts:
                    continue  # a comment inside a continued instruction
                break
            if line.endswith("\\"):
                parts.append(line[:-1])
                continue
            parts.append(line)
            break
        joined = " ".join(p.strip() for p in parts).strip()
        if not joined:
            continue
        word, _, rest = joined.partition(" ")
        out.append((start + 1, i, word.upper(), rest.strip()))
        marker = _HEREDOC.search(rest)
        if marker:
            while i < len(lines) and lines[i].strip() != marker[1]:
                i += 1
            i += 1
    return out


def _fill(value: str, args: dict[str, str | None]) -> str:
    """A FROM value with ARG defaults filled in; "" when a variable has none."""
    missing = False

    def swap(m: re.Match[str]) -> str:
        nonlocal missing
        name = m[1] or m[3]
        found = args.get(name)
        if found is None:
            found = m[2]
        if found is None:
            missing = True
            return ""
        return found

    out = _VAR.sub(swap, value)
    return "" if missing or "$" in out else out


def _parts(value: str) -> list[tuple[str, bool]]:
    """A FROM value cut into (text, is it a variable) pieces, lower case."""
    out, at = [], 0
    for m in _VAR.finditer(value):
        out += [(value[at : m.start()].lower(), False), (m[0], True)]
        at = m.end()
    return [*out, (value[at:].lower(), False)]


def _words(rest: str) -> list[str]:
    try:
        return shlex.split(rest, posix=True)
    except ValueError:
        return rest.split()


def _pairs(instruction: str, rest: str) -> list[tuple[str, str]]:
    """(name, value) of an ENV or ARG line. ARG with no default sets nothing."""
    words = _words(rest)
    if not words:
        return []
    if instruction == "ENV" and "=" not in words[0]:
        return [(words[0], " ".join(words[1:]))]  # the old form: ENV NAME value
    return [(n, v) for n, eq, v in (w.partition("=") for w in words) if eq]


def parse(text: str) -> Dockerfile:
    out = Dockerfile()
    args: dict[str, str | None] = {}
    entry: set[int] = set()  # stages with an ENTRYPOINT: a later CMD only gives it arguments
    for first, last, word, rest in _instructions(text):
        stage = out.stages[-1] if out.stages else None
        if word == "ARG":
            for token in _words(rest):
                name, eq, value = token.partition("=")
                if stage is None:
                    args[name] = value if eq else None
        if word in ("ARG", "ENV"):
            out.settings += [(first, last, n, v) for n, v in _pairs(word, rest)]
        elif word == "FROM":
            words = [w for w in rest.split() if not w.startswith("--")]
            if not words:
                continue
            name = words[2] if len(words) > 2 and words[1].upper() == "AS" else ""
            names = {s.name.lower(): i for i, s in enumerate(out.stages) if s.name}
            filled = _fill(words[0], args)
            parent = names.get((filled or words[0]).lower())
            pieces = _parts(words[0])
            if parent is None and not filled and any(t and not v for t, v in pieces):
                # FROM build_${TARGETARCH}: an earlier stage picked by a build argument.
                shape = re.compile("".join(".*" if v else re.escape(t) for t, v in pieces))
                parent = next((i for n, i in names.items() if shape.fullmatch(n)), None)
            image = "" if parent is not None else filled
            out.stages.append(Stage(first, image, words[0], name, parent))
        elif stage is None:
            continue
        elif word == "USER":
            stage.user = rest.split()[0] if rest.split() else None
        elif word == "HEALTHCHECK":
            stage.healthcheck = rest.strip().upper() != "NONE"
        elif word == "ENTRYPOINT":
            stage.program = rest
            entry.add(id(stage))
        elif word == "CMD" and id(stage) not in entry:
            stage.program = rest
        elif word == "RUN":
            stage.runs += " " + rest
        elif word == "ADD":
            words = _words(rest)
            sources = [w for w in words if not w.startswith("--")][:-1]
            if any(w.startswith("--checksum=") for w in words):
                continue
            out.adds += [
                (first, w) for w in sources if w.lower().startswith(("http://", "https://"))
            ]
    return out


def split_ref(image: str) -> tuple[str, str, str]:
    """(name, tag, digest) of an image reference."""
    name, _, digest = image.partition("@")
    last = name.rsplit("/", 1)[-1]
    tag = last.partition(":")[2]
    return (name[: -len(tag) - 1] if tag else name), tag, digest


def unpinned(image: str) -> bool:
    """No tag and no digest, or the tag latest."""
    _, tag, digest = split_ref(image)
    return not digest and tag in ("", "latest")


def _is_root(user: str | None) -> bool:
    return user is None or user.partition(":")[0].lower() in _ROOT_USERS


def target(doc: Dockerfile) -> tuple[int, bool]:
    """(the stage that ships, whether the file says so). It is the last stage, as `docker build`
    takes it. A file with several targets can end in a helper: then a stage named release (or
    prod, runtime...) that the last one isn't built on ships, when the last stage starts no
    program of its own or is named for development. When an earlier stage starts a program and
    the last one doesn't, or both could ship, we can't tell: the last stage, and False."""
    last = len(doc.stages) - 1
    built_on = {id(s) for s in doc.chain(last)}
    last_runs = any(s.program for s in doc.chain(last))
    named = [
        i
        for i, s in enumerate(doc.stages)
        if s.name.lower() in _SHIP_NAMES and id(s) not in built_on
    ]
    if named:
        if not last_runs or _DEV_NAME.search(doc.stages[last].name):
            return named[-1], True
        return last, False
    others_run = any(s.program for s in doc.stages if id(s) not in built_on)
    return last, last_runs or not others_run


def _starts(program: str) -> str:
    """The name of what a CMD or ENTRYPOINT starts, without a shell or init wrapper in front."""
    for word in re.split(r"[\s,\[\]\"']+", program):
        name = word.rsplit("/", 1)[-1].lower()
        if name and name not in _WRAPPERS and not name.startswith("-"):
            return name.rsplit(".", 1)[0] if "." in name[1:] else name
    return ""


def purpose(rel: str, doc: Dockerfile) -> str:
    """BUILD for a file whose container only builds something (a package, a compiler image): its
    program is a build script, or it starts none and installs packaging tools or is named a
    builder. BASE for one named a base image that starts no program. "" for an app's image."""
    if not doc.stages:
        return ""
    chain = doc.chain(target(doc)[0])
    program = next((s.program for s in chain if s.program), "")
    if program:
        return BUILD if _BUILD_PROGRAM.match(_starts(program)) else ""
    name = rel.rsplit("/", 1)[-1]
    if _PACKAGING.search(chain[0].runs) or _BUILD_FILE.search(name):
        return BUILD
    return BASE if _BASE_FILE.search(name) else ""


def checks(text: str, doc: Dockerfile, rel: str = "") -> dict[str, list[Place]]:
    """What the five checks find in one Dockerfile, by kind. rel is its path, for purpose()."""
    out: dict[str, list[Place]] = {k: [] for k in (UNPINNED, ROOT, SECRET, ADD_URL, NO_HEALTHCHECK)}
    if not doc.stages:
        return out
    for stage in doc.stages:
        if stage.image and stage.image.lower() != "scratch" and unpinned(stage.image):
            out[UNPINNED].append(Place(stage.line, stage.image))
    chain = doc.chain(target(doc)[0])
    kind = purpose(rel, doc)
    user = next((s.user for s in chain if s.user is not None), None)
    by_tag = user is None and _NONROOT.search(chain[-1].raw)
    if kind != BUILD and _is_root(user) and not by_tag:
        last = next((s for s in chain if s.user is not None), chain[0])
        out[ROOT].append(Place(last.line if user else 0, "USER root" if user else "no USER line"))
    checked = next((s.healthcheck for s in chain if s.healthcheck is not None), False)
    if not kind and not checked:
        out[NO_HEALTHCHECK].append(Place(0, ""))
    # gitleaks' rules by line; a key that is public by design is no finding here.
    rules = {h["line"]: h["rule"] for h in gitleaks.scan_text(text) if not h["public"]}
    lines: dict[tuple[int, int], list[str]] = {}
    for start, end, name, value in doc.settings:
        lines.setdefault((start, end), []).extend([name] if named_secret(name, value) else [])
    for (start, end), names in lines.items():
        rule = next((rules[n] for n in range(start, end + 1) if n in rules), "")
        mark = f" ({rule})" if rule else ""
        out[SECRET] += [Place(start, name + mark) for name in names]
        if rule and not names:  # a known kind of key behind a name that says nothing
            out[SECRET].append(Place(start, f"line {start}: {rule}"))
    out[ADD_URL] = [Place(line, _host(url)) for line, url in doc.adds]
    return out


def _host(url: str) -> str:
    """The host of a download address: the path can hold a token."""
    return url.split("://", 1)[-1].split("/", 1)[0].rsplit("@", 1)[-1]


def shipped_base(doc: Dockerfile, rel: str = "") -> tuple[Stage, str] | None:
    """The image the shipped container is built on: the stage that names it, and where it sits
    ("final stage", or which earlier stage the final one starts from). None for FROM scratch and
    for a file whose container only builds something (nothing in it ships)."""
    if not doc.stages or purpose(rel, doc) == BUILD:
        return None
    at, _ = target(doc)
    chain = doc.chain(at)
    root = chain[-1]
    if root.raw.lower() == "scratch":
        return None
    final = "final stage" if at == len(doc.stages) - 1 else f"stage {doc.stages[at].name}"
    where = final if len(chain) == 1 else f"{final}, built on stage {root.name}"
    return root, where
