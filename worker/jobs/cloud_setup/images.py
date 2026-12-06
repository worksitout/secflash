"""Known holes in a base image: Trivy reads the image a Dockerfile's FROM names straight from its
public registry and lists the operating system packages with holes that already have a fix,
grouped per image, never one row per advisory. With deep image scans on (Settings, on by default)
the libraries baked into the image (Node, Python, Go, Ruby, Java) are listed the same way, and the
image's files and settings are read for keys and setup faults (image_deep.py); off, the command
is the one from before the switch. No Docker daemon and no socket (--image-src
remote), no registry password (a bare environment with an empty home folder),
only the public registries listed here: anything else, a local-looking name or an address with a
port is refused before any request. Capped in size (Trivy refuses a bigger image), in time and in
how many images one scan reads; Trivy's downloads go to a folder of our own that is deleted in a
finally. Trivy's vulnerability database is the one the server audit already keeps in the data
folder. It runs inside the code scan, a heavy job, so it waits its turn like one. "A newer tag
has N fewer" is said only after that newer tag was read the same way (compare): at most
MAX_NEWER extra reads per code scan, of tags picked from the registry's own list. Each read's
time and, where the system says it, its peak memory are kept on the row. At most MAX_IMAGES
images, one tag per repository, and BUDGET seconds of reads per scan; the rest are counted.
Uses: subprocess (trivy), core.config, .image_deep, .image_tags, .tag_list,
worker.jobs.server.packages (exploited_cves). Used by: worker.jobs.cloud_setup,
tests/test_cloud_setup_images.py, tests/test_cloud_setup_deep.py, tests/test_cloud_setup_newer.py.
"""

import json
import logging
import os
import re
import shutil
import subprocess  # noqa: S404 (fixed binary and arguments, no shell)
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.config import get_settings
from worker.jobs.cloud_setup import image_deep, image_tags, tag_list
from worker.jobs.cloud_setup.dockerfile import split_ref
from worker.jobs.server.packages import exploited_cves

log = logging.getLogger("secflash.worker.cloud_setup")

TIMEOUT = 300
MAX_IMAGE_SIZE = "2GB"
# Images read per code scan. Reads run one after the other and each Trivy process ends before the
# next starts, so memory does not add up; time does. Five covers an app's own base plus a compose
# stack's web server, database, cache and queue; BUDGET bounds what they may cost together.
MAX_IMAGES = 5
# Seconds for every image read of one scan together (newer tags included): once spent, no new
# read starts and the rest are counted as not read. With one read's TIMEOUT on top this stays
# under what three slow reads and two newer tags could take before (5 x TIMEOUT).
BUDGET = 600
MAX_NEWER = 2  # newer tags read for comparison, per code scan
NODE = "library/node"  # its even majors are the long-term ones
MAX_PACKAGES = 60
MAX_ADVISORIES = 15  # per package
RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
SEVERITY_NAMES = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium"}
# How an image is read. PLAIN: operating system packages only, the command from before deep image
# scans. DEEP: libraries too, plus keys and setup faults in the image's files and settings.
# HOLES: a newer tag read only to count its holes, so libraries too and nothing else.
PLAIN, DEEP, HOLES = "plain", "deep", "holes"
# Trivy's --parallel is 5 by default: how many files it reads at once. Two keeps what the key
# reader holds in memory small, on a worker capped at 1536 MB.
PARALLEL = "2"
# Go's own soft memory limit for the Trivy process, deep reads only: it collects garbage harder
# as it gets near, well under the worker's cap.
GO_MEMORY_LIMIT = "1000MiB"
# Trivy's result types for libraries, in plain words; any other type keeps Trivy's name.
LIBRARY_KINDS = {
    "node-pkg": "Node.js",
    "python-pkg": "Python",
    "gobinary": "Go program",
    "jar": "Java",
    "gemspec": "Ruby",
}
DOCKER_HUB = "docker.io"
REGISTRIES = {
    "docker.io": DOCKER_HUB,
    "index.docker.io": DOCKER_HUB,
    "registry-1.docker.io": DOCKER_HUB,
    "ghcr.io": "ghcr.io",
    "quay.io": "quay.io",
    "gcr.io": "gcr.io",
    "public.ecr.aws": "public.ecr.aws",
    "mcr.microsoft.com": "mcr.microsoft.com",
}
# Docker Hub's official images people build apps on. A bare name outside this list ("api-base")
# is more likely an image built on the same machine than one Docker Hub has, so it isn't asked for.
OFFICIAL = frozenset(
    {
        "alpine",
        "amazoncorretto",
        "amazonlinux",
        "bash",
        "buildpack-deps",
        "busybox",
        "caddy",
        "composer",
        "debian",
        "eclipse-temurin",
        "elixir",
        "erlang",
        "gradle",
        "golang",
        "haproxy",
        "httpd",
        "mariadb",
        "maven",
        "memcached",
        "mongo",
        "mysql",
        "nginx",
        "node",
        "openjdk",
        "perl",
        "php",
        "postgres",
        "pypy",
        "python",
        "rabbitmq",
        "redis",
        "rockylinux",
        "ruby",
        "rust",
        "swift",
        "tomcat",
        "traefik",
        "ubuntu",
        "wordpress",
    }  # fmt: skip
)
_PATH = re.compile(
    r"[a-z0-9]+(?:(?:\.|_{1,2}|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_{1,2}|-+)[a-z0-9]+)*)*"
)
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")

NOT_PUBLIC = "It isn't on a public registry SecFlash reads."
LOCAL_NAME = "It looks like an image built on your own machine, not one a registry has."
NOT_AN_IMAGE = "The Dockerfile's FROM line isn't an image name SecFlash can read."
NO_DEFAULT = "FROM uses a build argument with no default, so the image isn't known."
TOO_MANY = f"Only {MAX_IMAGES} images are read per scan."
TIME_UP = f"The {BUDGET // 60} minutes for reading images in one scan were used up."
SAME_REPO = "Another tag of the same image is read in this scan: {image}."


class Refused(Exception):
    """Why an image isn't asked for, in plain words."""


class TrivyFailed(RuntimeError):
    """Why an image wasn't read. plain_may_work: the read ran out of time or was stopped from
    outside (out of memory, most likely), so the lighter read may still get through."""

    def __init__(self, reason: str, plain_may_work: bool = False) -> None:
        super().__init__(reason)
        self.plain_may_work = plain_may_work


@dataclass(frozen=True)
class Ref:
    registry: str
    path: str  # "library/node"
    tag: str
    digest: str

    @property
    def full(self) -> str:
        """What Trivy is handed: always with the registry, never a bare name."""
        tail = f"@{self.digest}" if self.digest else f":{self.tag or 'latest'}"
        return f"{self.registry}/{self.path}{tail}"

    @property
    def shown(self) -> str:
        """The short form people write: node:22-slim, ghcr.io/owner/app:1.2."""
        path = self.path.removeprefix("library/") if self.registry == DOCKER_HUB else self.path
        host = "" if self.registry == DOCKER_HUB else f"{self.registry}/"
        tail = f":{self.tag}" if self.tag else ("@" + self.digest[:19] if self.digest else "")
        return f"{host}{path}{tail}"


def parse_ref(image: str) -> Ref:
    """An image reference on an allowed public registry, or Refused."""
    if not image:
        raise Refused(NO_DEFAULT)
    name, tag, digest = split_ref(image.strip())
    first, slash, rest = name.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry = REGISTRIES.get(first.lower())
        if registry is None:
            raise Refused(NOT_PUBLIC)
        path = rest
        if registry == DOCKER_HUB and "/" not in path:
            # "docker.io/ruby": with the registry written out, one name is an official image.
            path = f"library/{path}"
    else:
        registry, path = DOCKER_HUB, name
        if not slash:
            if name not in OFFICIAL:
                raise Refused(LOCAL_NAME)
            path = f"library/{name}"
    if registry == DOCKER_HUB and path.count("/") != 1:
        raise Refused(NOT_AN_IMAGE)
    ok = _PATH.fullmatch(path) and (not tag or _TAG.fullmatch(tag))
    if not ok or (digest and not _DIGEST.fullmatch(digest)):
        raise Refused(NOT_AN_IMAGE)
    return Ref(registry, path, tag, digest)


def repository(image: str) -> str | None:
    """The image without its tag (docker.io/library/node), None when it isn't one we read."""
    try:
        ref = parse_ref(image)
    except Refused:
        return None
    return f"{ref.registry}/{ref.path}"


def command(exe: str, ref: Ref, mode: str = PLAIN) -> list[str]:
    """Flags as listed in Trivy 0.75's `trivy image` reference. --image-src remote: the registry
    only, never a Docker, containerd or podman socket. --ignore-unfixed: only holes with a fix.
    PLAIN is the command from before deep image scans, flag for flag. The other two read
    libraries as well (--pkg-types os,library) and leave --skip-java-db-update out: a jar is
    matched through Trivy's Java index, which Trivy downloads into TRIVY_CACHE_DIR/java-db the
    first time an image holds a jar and reuses after that (it refreshes it every three days).
    DEEP also reads the image's files for keys (--scanners secret) and its settings for keys and
    setup faults (--image-config-scanners). --list-all-pkgs=false keeps packages with no hole out
    of the report."""
    tail = [
        "--disable-telemetry", "--skip-version-check", "--max-image-size", MAX_IMAGE_SIZE,
        "--timeout", f"{TIMEOUT - 30}s", ref.full,
    ]  # fmt: skip
    head = [exe, "image", "--image-src", "remote", "--scanners"]
    if mode == PLAIN:
        return [
            *head, "vuln", "--pkg-types", "os", "--ignore-unfixed", "--format", "json", "--quiet",
            "--skip-java-db-update", *tail,
        ]  # fmt: skip
    what = ["vuln", "--pkg-types", "os,library"]
    if mode == DEEP:
        what = ["vuln,secret", *what[1:], "--image-config-scanners", "misconfig,secret"]
    return [
        *head, *what, "--ignore-unfixed", "--format", "json", "--quiet", "--list-all-pkgs=false",
        "--parallel", PARALLEL, *tail,
    ]  # fmt: skip


def _env(box: Path, mode: str = PLAIN) -> dict[str, str]:
    """A bare environment: no registry login can reach Trivy (an empty home has no Docker config),
    its downloads land in our folder, and its databases (known holes, and the Java index a deep
    read needs) are the ones in the data folder. A deep read also gets Go's memory limit."""
    keep = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
    if mode != PLAIN:
        keep["GOMEMLIMIT"] = GO_MEMORY_LIMIT
    tmp = str(box / "tmp")
    return {
        **keep,
        "HOME": str(box),
        "DOCKER_CONFIG": str(box / "docker"),
        "TMPDIR": tmp,
        "TMP": tmp,
        "TEMP": tmp,
        "TRIVY_CACHE_DIR": str(Path(get_settings().data_dir) / "trivy"),
    }


def _why(stderr: str) -> str:
    """Trivy's failure in plain words; its own last line when it is none of the usual ones."""
    low = stderr.lower()
    if "unauthorized" in low or "denied" in low or "manifest_unknown" in low or "not found" in low:
        return "The registry has no public image with that name and tag."
    if "exceeds" in low and "size" in low:
        return f"The image is over {MAX_IMAGE_SIZE}, the most SecFlash downloads."
    if "toomanyrequests" in low or "rate limit" in low:
        return "The registry is limiting downloads right now. The next code scan tries again."
    return f"Trivy exited with an error: {stderr.strip()[-200:]}"


def run_trivy(ref: Ref, scratch: Path, mode: str = PLAIN) -> dict[str, Any]:
    """Trivy's JSON report of one image. Everything it downloaded is deleted before returning.
    The report is only ever held in memory: a deep read's report carries the lines keys were
    found on, and those are never written or logged (image_deep keeps the kind and the place)."""
    exe = shutil.which("trivy")
    if exe is None:
        raise TrivyFailed("Trivy isn't installed in the worker.")
    box = Path(tempfile.mkdtemp(prefix="image-", dir=scratch))
    try:
        (box / "tmp").mkdir()
        proc = subprocess.run(  # noqa: S603 (fixed binary; the image name is checked by parse_ref)
            command(exe, ref, mode),
            cwd=box,  # an empty folder: no trivy.yaml or .trivyignore from anywhere applies
            env=_env(box, mode),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TrivyFailed(f"Reading the image took over {TIMEOUT // 60} minutes.", True) from exc
    except OSError as exc:
        raise TrivyFailed(f"Trivy didn't start: {type(exc).__name__}") from exc
    finally:
        shutil.rmtree(box, ignore_errors=True)
    if proc.returncode < 0:
        # Ended by a signal: the system's out-of-memory killer, or a cancelled scan.
        raise TrivyFailed("Trivy was stopped before it finished, most likely out of memory.", True)
    if proc.returncode != 0:
        raise TrivyFailed(_why(proc.stderr))
    try:
        report = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise TrivyFailed("Trivy's report couldn't be read.") from exc
    return report if isinstance(report, dict) else {}


def _packages(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Per package: its holes with a fix, the same hole listed twice counted once. An operating
    system package is one row per name; a library is one per name and version (an image can hold
    two copies), with what kind it is and where in the image it sits."""
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for result in report.get("Results") or []:
        library = result.get("Class") == "lang-pkgs"
        kind = ""
        if library:
            kind = str(result.get("Type") or "")
            kind = LIBRARY_KINDS.get(kind, kind) or "library"
        target = str(result.get("Target") or "")
        for vuln in result.get("Vulnerabilities") or []:
            name, ref = str(vuln.get("PkgName", "")), str(vuln.get("VulnerabilityID", ""))
            fixed = str(vuln.get("FixedVersion") or "")
            if not name or not ref or not fixed:
                continue
            version = str(vuln.get("InstalledVersion", ""))
            row = out.setdefault(
                (kind, name, version if library else ""),
                {"name": name, "version": version, "holes": {}},
            )
            if library and "kind" not in row:
                # Trivy names the file for a library; a Go program's own path is the target.
                path = str(vuln.get("PkgPath") or (target if "/" in target else ""))
                row |= {"kind": kind, "path": path[:300]}
            row["holes"][ref] = {
                "id": ref,
                "severity": SEVERITY_NAMES.get(str(vuln.get("Severity")), "low"),
                "title": str(vuln.get("Title") or "")[:200],
                "fixed_version": fixed,
                "link": str(vuln.get("PrimaryURL") or ""),
            }
    return list(out.values())


def _package_row(pkg: dict[str, Any], exploited: set[str]) -> dict[str, Any]:
    holes = [{**h, "exploited": h["id"] in exploited} for h in pkg["holes"].values()]
    holes.sort(key=lambda h: (not h["exploited"], -RANK[h["severity"]], h["id"]))
    fixes = list(dict.fromkeys(h["fixed_version"] for h in holes))
    return {
        # A library says what kind it is and where it sits; a system package has neither.
        **({"kind": pkg["kind"], "path": pkg["path"]} if "kind" in pkg else {}),
        "name": pkg["name"],
        "version": pkg["version"],
        # One fixed version when every hole names the same one; else each advisory has its own.
        "fixed_version": fixes[0] if len(fixes) == 1 else "",
        "severity": max((h["severity"] for h in holes), key=RANK.__getitem__),
        "advisories": len(holes),
        "exploited": sum(h["exploited"] for h in holes),
        "top": holes[:MAX_ADVISORIES],
    }


def read_report(report: dict[str, Any]) -> dict[str, Any]:
    """What one image's report says: its operating system, and its packages with holes, the ones
    to act on first on top (exploited, then severity, then how many). `libraries` is how many of
    those packages are libraries baked into the image (none when it was read the plain way)."""
    packages = _packages(report)
    every = {ref for pkg in packages for ref in pkg["holes"]}
    exploited = exploited_cves(every) if every else set()
    rows = [_package_row(pkg, exploited) for pkg in packages]
    rows.sort(key=lambda r: (-r["exploited"], -RANK[r["severity"]], -r["advisories"], r["name"]))
    counts = dict.fromkeys(RANK, 0)
    for pkg in packages:
        for hole in pkg["holes"].values():
            counts[hole["severity"]] += 1
    system = (report.get("Metadata") or {}).get("OS") or {}
    return {
        "os": " ".join(str(system.get(k) or "") for k in ("Family", "Name")).strip(),
        "end_of_life": bool(system.get("EOSL")),
        "packages": len(rows),
        "libraries": sum("kind" in r for r in rows),
        "advisories": sum(counts.values()),
        "counts": counts,
        "exploited": len(every & exploited),
        "severity": max((r["severity"] for r in rows), key=RANK.__getitem__, default=""),
        "top": rows[:MAX_PACKAGES],
    }


def children_peak_kb() -> int | None:
    """The most memory any finished child process of this worker has held, in KB; None where the
    system doesn't say (Windows). It only ever grows, so a read that raised it was the biggest."""
    if sys.platform == "win32":
        return None
    import resource

    return int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


def cost(started: float, before: int | None) -> dict[str, Any]:
    """What one read cost: seconds, and Trivy's peak memory. peak_mb when this read set the
    worker's high mark, so the number is its own; else peak_mb_under, the mark it stayed below."""
    out: dict[str, Any] = {"seconds": round(time.monotonic() - started, 1)}
    after = children_peak_kb()
    if before is not None and after is not None:
        out["peak_mb" if after > before else "peak_mb_under"] = round(after / 1024)
    return out


def scan_image(image: str, scratch: Path, mode: str = PLAIN) -> dict[str, Any]:
    """One image's row: read ("scanned", with its packages), refused before any request
    ("refused"), or tried and not read ("failed"), each with its reason. A deep read that ran out
    of time or memory is tried once more the plain way, so the switch never costs the row its
    operating system packages; the row then says why the deep part wasn't read (deep_failed)."""
    try:
        ref = parse_ref(image)
    except Refused as exc:
        return {"image": image or "", "state": "refused", "reason": str(exc)}
    base = {"image": ref.shown, "registry": ref.registry, "tag": ref.tag}
    started, before = time.monotonic(), children_peak_kb()
    lighter: dict[str, Any] = {}
    try:
        try:
            report = run_trivy(ref, scratch, mode) if mode != PLAIN else run_trivy(ref, scratch)
        except TrivyFailed as exc:
            if mode == PLAIN or not exc.plain_may_work:
                raise
            lighter = {"deep_failed": str(exc)[:300]}
            mode = PLAIN
            report = run_trivy(ref, scratch)
    except TrivyFailed as exc:
        spent = cost(started, before)
        return {**base, "state": "failed", "reason": str(exc)[:300], "cost": spent} | lighter
    row = {**base, "state": "scanned", "reason": "", **read_report(report)}
    if mode == DEEP:
        row |= image_deep.read(report)
    return row | lighter | {"deep": mode != PLAIN, "cost": cost(started, before)}


def _candidates(image: str, limit: int) -> list[str]:
    """Up to `limit` newer tags of a tagged image, in full, as its registry lists them."""
    ref = parse_ref(image)
    if ref.digest or not ref.tag or image_tags.parse(ref.tag) is None:
        return []
    tags = tag_list.list_tags(ref.registry, ref.path)
    even = ref.registry == DOCKER_HUB and ref.path == NODE
    picks = image_tags.pick(ref.tag, tags, even_majors=even)[:limit]
    return [Ref(ref.registry, ref.path, tag, "").full for tag in picks]


def compare(
    row: dict[str, Any], image: str, scratch: Path, budget: int, deep: bool = False
) -> tuple[list[dict[str, Any]], int]:
    """Newer tags of a scanned image that have fewer holes with a fix, the fewest first, and how
    many extra images were read for it (at most `budget`). A tag list that can't be had, a tag
    that can't be read or one with as many holes or more just isn't listed: never an error.
    `deep`: the image's libraries were counted, so the newer tags' are too (HOLES), or the two
    numbers wouldn't be about the same thing."""
    try:
        candidates = _candidates(image, budget) if budget > 0 else []
    except Exception:  # noqa: BLE001 - a comparison must never fail the scan
        log.warning("No newer tags listed for %s", row.get("image"), exc_info=True)
        return [], 0
    out: list[dict[str, Any]] = []
    for candidate in candidates:
        try:
            other = (
                scan_image(candidate, scratch, HOLES) if deep else scan_image(candidate, scratch)
            )
        except Exception:  # noqa: BLE001 - same
            log.warning("Newer tag %s wasn't read", candidate, exc_info=True)
            continue
        if other["state"] == "scanned" and other["advisories"] < row["advisories"]:
            out.append(
                {
                    "image": other["image"],
                    "os": other["os"],
                    "advisories": other["advisories"],
                    "packages": other["packages"],
                    "fewer": row["advisories"] - other["advisories"],
                    "exploited": other["exploited"],
                }
            )
    out.sort(key=lambda n: n["advisories"])
    return out, len(candidates)
