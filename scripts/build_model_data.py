"""Builds worker/data/models/: which library calls take request input and which are dangerous to
hand it to, per language, read from the model data files of CodeQL and the taint stubs of Pysa at
one pinned commit each (both MIT). Only data files are fetched, by exact path; neither program is
installed or run. A maintainer runs it; a scan never does (worker/data/models/README.md).
Uses: scripts/model_data_readers.py, the standard library, and curl when Python can't check a
certificate on this machine.
Used by: the owner: python -I scripts/build_model_data.py [--cache DIR] [--update]
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess  # noqa: S404 (curl, as a second way to download)
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I leaves this folder out

from model_data_readers import COLUMNS, Row, codeql_rows, pysa_rows, read_models  # noqa: E402

CODEQL_REPO = "github/codeql"
CODEQL_COMMIT = "fe4820ab48ecd83a2ff590977f58beb27bc8ee10"
CODEQL_DATE = "2026-11-18"
PYSA_REPO = "meta/pyre-check"  # facebook/pyre-check, renamed; the old address redirects here
PYSA_COMMIT = "d5614e0a75f539443225fce3c3c55a77cfbfb72c"
PYSA_DATE = "2026-06-26"
# SHA-256 of worker/data/models/SOURCES.sha256, the list of every upstream file read and its hash.
MANIFEST_SHA256 = "6a8e4981178e00a685e95166f91c286962564bef137dffee21d7adc04ae28d6f"

OUT = Path(__file__).resolve().parents[1] / "worker" / "data" / "models"
MANIFEST = "SOURCES.sha256"
# Our file name -> CodeQL's folder. TypeScript reads javascript.json and Kotlin java.json
# (worker/model_data.py). Swift has no model data files upstream at this commit.
LANGUAGES = {
    "python": "python",
    "javascript": "javascript",
    "go": "go",
    "java": "java",
    "ruby": "ruby",
    "csharp": "csharp",
    "rust": "rust",
}
MODEL_ENDINGS = (".model.json", ".model.yml")
# Most model data files sit in <language>/ql/lib/ext/. Python, JavaScript, Ruby and Rust keep some
# in the folders of their framework libraries instead (84 files at this commit): the same kind of
# data file, taken by its ending; the .qll files beside them are never fetched. False keeps to
# ext/ alone.
CODEQL_OUTSIDE_EXT = True
# Never fetched, whatever a listing says: CodeQL's queries, libraries and query help.
FORBIDDEN_ENDINGS = (".ql", ".qll", ".qhelp", ".qls", ".qlref")
FORBIDDEN_FOLDERS = {"src", "queries", "Security", "test", "examples"}
PYSA_FOLDERS = ("stubs/taint/", "stubs/third_party_taint/")


def allowed(origin: str, path: str) -> bool:
    """Whether a file may be fetched at all: a model data file of CodeQL, a taint stub or
    taint.config of Pysa, or either LICENSE. Queries and libraries never pass."""
    parts = path.split("/")
    if ".." in parts or path.endswith(FORBIDDEN_ENDINGS):
        return False
    if path == "LICENSE":
        return True
    if origin == "codeql":
        return (
            path.endswith(MODEL_ENDINGS)
            and len(parts) > 3
            and parts[0] in LANGUAGES.values()
            and parts[1:3] == ["ql", "lib"]
            and (CODEQL_OUTSIDE_EXT or parts[3] == "ext")
            and FORBIDDEN_FOLDERS.isdisjoint(parts)
        )
    if origin == "pysa":
        return path.startswith(PYSA_FOLDERS) and (
            path.endswith(".pysa") or parts[-1] == "taint.config"
        )
    return False


# --- downloading ------------------------------------------------------------------------------


def _download(url: str, token: str = "") -> bytes:
    """The body of a URL, certificate checked. Python first; curl (which reads the system's own
    certificate store) when Python can't build the chain, as happens on some Windows machines."""
    headers = {"User-Agent": "model-data-build", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 (https, fixed hosts)
    last: Exception | None = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:  # noqa: S310
                return bytes(answer.read())
        except OSError as error:
            last = error
    curl = shutil.which("curl")
    if curl is None:
        raise RuntimeError(f"could not download {url}: {last}")
    command = [curl, "-fsSL", "--retry", "3", "-A", headers["User-Agent"]]
    if token:
        command += ["-H", f"Authorization: Bearer {token}"]
    done = subprocess.run([*command, url], capture_output=True, check=False)  # noqa: S603
    if done.returncode != 0:
        raise RuntimeError(f"could not download {url}: {last}; curl exit {done.returncode}")
    return done.stdout


def _api(cache: Path, url: str) -> Any:
    """One GitHub API answer, kept in the cache (60 calls an hour without a token)."""
    name = hashlib.sha1(url.encode(), usedforsecurity=False).hexdigest()
    kept = cache / "api" / f"{name}.json"
    if not kept.exists():
        kept.parent.mkdir(parents=True, exist_ok=True)
        kept.write_bytes(_download(url, os.environ.get("GITHUB_TOKEN", "")))
    return json.loads(kept.read_text(encoding="utf-8"))


def _tree(cache: Path, repo: str, sha: str) -> list[tuple[str, str]]:
    """(path, git blob id) of every file under a tree, names only."""
    answer = _api(cache, f"https://api.github.com/repos/{repo}/git/trees/{sha}?recursive=1")
    if answer.get("truncated"):
        raise RuntimeError(f"the listing of {repo} tree {sha} is cut short")
    return [(e["path"], e["sha"]) for e in answer["tree"] if e["type"] == "blob"]


def _folder(cache: Path, repo: str, commit: str, folder: str, name: str) -> str:
    """The tree id of one named folder inside a folder, at the commit."""
    listing = _api(cache, f"https://api.github.com/repos/{repo}/contents/{folder}?ref={commit}")
    found = [e["sha"] for e in listing if e["name"] == name and e["type"] == "dir"]
    if not found:
        raise RuntimeError(f"{repo}: no {folder}/{name} at {commit}")
    return str(found[0])


def list_files(cache: Path) -> list[tuple[str, str, str]]:
    """(origin, path, git blob id) of every file to read. Listings give names; nothing is
    opened here, and a name that isn't a model data file is passed over."""
    wanted: list[tuple[str, str, str]] = []
    for folder in LANGUAGES.values():
        lib = _folder(cache, CODEQL_REPO, CODEQL_COMMIT, f"{folder}/ql", "lib")
        for path, blob in _tree(cache, CODEQL_REPO, lib):
            full = f"{folder}/ql/lib/{path}"
            if allowed("codeql", full):
                wanted.append(("codeql", full, blob))
    for name in ("taint", "third_party_taint"):
        tree = _folder(cache, PYSA_REPO, PYSA_COMMIT, "stubs", name)
        for path, blob in _tree(cache, PYSA_REPO, tree):
            full = f"stubs/{name}/{path}"
            if allowed("pysa", full):
                wanted.append(("pysa", full, blob))
    return sorted(wanted)


def _blob_id(body: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(body) + body, usedforsecurity=False).hexdigest()


def fetch(cache: Path, origin: str, path: str, blob: str = "") -> bytes:
    """One upstream file at the pinned commit, from the cache or the network. With a blob id
    (from the commit's own listing), the body must be that blob."""
    if not allowed(origin, path):
        raise RuntimeError(f"refusing to fetch {origin}:{path}")
    repo, commit = (CODEQL_REPO, CODEQL_COMMIT) if origin == "codeql" else (PYSA_REPO, PYSA_COMMIT)
    kept = cache / "raw" / origin / commit / path
    if kept.exists():
        body = kept.read_bytes()
    else:
        body = _download(f"https://raw.githubusercontent.com/{repo}/{commit}/{path}")
        kept.parent.mkdir(parents=True, exist_ok=True)
        kept.write_bytes(body)
    if blob and _blob_id(body) != blob:
        kept.unlink()
        raise RuntimeError(f"{origin}:{path} is not the file the commit lists")
    return body


# --- writing ------------------------------------------------------------------------------------


def _line(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def render(lang: str, rows: list[Row], groups: dict[str, list[str]], manifest_sha: str) -> bytes:
    """One language's data file: a header, the upstream files, then one row per line."""
    files = sorted({row["file"] for row in rows})
    index = {name: i for i, name in enumerate(files)}
    defaults: Row = {"signature": "", "path": "", "subtypes": False}
    lines = sorted(
        {
            _line([index[r["file"]] if c == "file" else r.get(c, defaults.get(c)) for c in COLUMNS])
            for r in rows
        }
    )
    head = {
        "about": "Library calls that take request input (source) or are dangerous to hand it "
        "to (sink). Built by scripts/build_model_data.py; see README.md beside this file.",
        "language": lang,
        "licence": "MIT; LICENSE-codeql.txt and LICENSE-pysa.txt beside this file",
        "codeql": {"repo": CODEQL_REPO, "commit": CODEQL_COMMIT},
        "pysa": {"repo": PYSA_REPO, "commit": PYSA_COMMIT},
        "manifest_sha256": manifest_sha,
        "columns": list(COLUMNS),
        "groups": {name: sorted(members) for name, members in sorted(groups.items())},
    }
    text = _line(head)[:-1] + ',\n"files":[\n' + ",\n".join(_line(f) for f in files)
    text += '\n],\n"rows":[\n' + ",\n".join(lines) + "\n]}\n"
    return text.encode("utf-8")


README = """# Library call lists (model data)

One file per language: which library calls hand the app **request input** (`source`) and which
are **dangerous to pass it to** (`sink`: SQL, a shell command, a file path, an outgoing address,
HTML, a redirect, a loader that builds objects, code, a template, a MongoDB query, an LDAP or
XPath query, an XML parser). Read by `worker/model_data.py`. A scan never downloads any of it.

Built by `scripts/build_model_data.py` from two upstream projects, **data files only**:

| From | What is read | Commit | Licence |
|---|---|---|---|
| [CodeQL](https://github.com/{codeql_repo}) | the model data files (`*.model.json`, `*.model.yml`) under `<language>/ql/lib/`, most of them in `ext/`: their `sourceModel`, `sinkModel` and `packageGrouping` rows | `{codeql_commit}` ({codeql_date}) | MIT, `LICENSE-codeql.txt` |
| [Pysa](https://github.com/{pysa_repo}) (in pyre-check) | the taint stubs (`*.pysa`) under `stubs/taint/` and `stubs/third_party_taint/`; `taint.config` is hashed and read for its kind names only | `{pysa_commit}` ({pysa_date}) | MIT, `LICENSE-pysa.txt` |

Neither program is installed, run or shipped. No CodeQL query (`.ql`), library (`.qll`) or query
help (`.qhelp`) is fetched: the script refuses any path that is not a model data file, and
`tests/test_model_data.py` checks that it does. Pysa's rule texts are not copied.

- Upstream files read: {file_count} ({codeql_files} CodeQL, {pysa_files} Pysa, and the two
  licences), each with its SHA-256 in `{manifest}`.
- SHA-256 of `{manifest}`: `{manifest_sha}`

| File | Sources | Sinks | SHA-256 |
|---|---|---|---|
{table}

Rows that are neither a request source nor one of the weaknesses above are left out (logging,
weak crypto, summaries of how data moves through a call, and the like). Ruby's model files hold
no source or sink rows at this commit, and Swift has no model files, so `ruby.json` is empty and
there is no `swift.json`. A source is kept when upstream calls it remote: mostly what a visitor
sends, but in Java and Rust also what another server answers.

## Columns

`role`, `kind` (ours), `upstream` (the kind as the upstream file names it), `package`, `type`,
`member`, `signature` (Java and C#), `at` (which argument, or the return value), `path` (the
upstream access path, JavaScript, Python, Ruby and Rust), `subtypes`, `provenance` (`manual`, or
how upstream generated the row), `origin` (`codeql` or `pysa`), `file` (index into `files`).
A package written `group:<name>` (Go) stands for the packages under `groups`.

## Refreshing it

1. Pick a commit of each project. Check that `LICENSE` at the root of both is still MIT and that
   no folder on the way to the model files has a licence file of its own.
2. Put the two commits and their dates in `scripts/build_model_data.py`.
3. Run `python -I scripts/build_model_data.py --update`. It lists the files (GitHub allows 60
   listing calls an hour without a token; set `GITHUB_TOKEN` for more), downloads them, checks
   each against the commit's own file id, and prints the new `MANIFEST_SHA256`.
4. Put that value in the script and run it again without `--update`: it writes the data files,
   `{manifest}`, the two licences and this page.
5. Run `tests/test_model_data.py`. It fails while the script, this page and the data disagree.
6. Read the kinds the script says it left out: a new upstream kind is not kept until it is added
   to the tables at the top of the script.
"""  # noqa: E501 (the table rows)


def build(cache: Path, update: bool) -> int:
    wanted = list_files(cache)
    print(f"{len(wanted)} model files listed; downloading what the cache lacks")
    with ThreadPoolExecutor(max_workers=6) as pool:
        bodies = list(pool.map(lambda w: fetch(cache, w[0], w[1], w[2]), wanted))
    licences = {origin: fetch(cache, origin, "LICENSE") for origin in ("codeql", "pysa")}
    for origin, body in licences.items():
        if not body.decode("utf-8").lstrip().startswith("MIT License"):
            raise RuntimeError(f"the LICENSE of {origin} is no longer MIT: stop and ask the owner")

    hashed = [
        (f"{o}:{p}", hashlib.sha256(b).hexdigest())
        for (o, p, _), b in zip(wanted, bodies, strict=True)
    ]
    hashed += [(f"{o}:LICENSE", hashlib.sha256(b).hexdigest()) for o, b in licences.items()]
    manifest = "".join(f"{digest}  {name}\n" for name, digest in sorted(hashed)).encode("utf-8")
    manifest_sha = hashlib.sha256(manifest).hexdigest()
    if manifest_sha != MANIFEST_SHA256:
        print(f'MANIFEST_SHA256 = "{manifest_sha}"')
        if not update:
            print("The files read are not the ones pinned. Nothing written.")
            return 1
        print("Put that line in scripts/build_model_data.py and run again without --update.")
        return 0

    per_lang: dict[str, list[Row]] = {lang: [] for lang in LANGUAGES}
    groups: dict[str, dict[str, list[str]]] = {lang: {} for lang in LANGUAGES}
    dropped: dict[str, Counter[str]] = {lang: Counter() for lang in LANGUAGES}
    for (origin, path, _), body in zip(wanted, bodies, strict=True):
        if origin == "codeql":
            lang = next(k for k, v in LANGUAGES.items() if v == path.split("/")[0])
            rows, grouped = codeql_rows(lang, read_models(path, body), dropped[lang])
            for name, members in grouped.items():
                groups[lang].setdefault(name, []).extend(members)
        elif path.endswith(".pysa"):
            lang = "python"
            rows = pysa_rows(body.decode("utf-8"), dropped[lang])
        else:
            continue  # taint.config: hashed, not turned into rows
        for row in rows:
            row["file"] = path
        per_lang[lang].extend(rows)

    OUT.mkdir(parents=True, exist_ok=True)
    table = []
    for lang, rows in per_lang.items():
        used = {r["package"][6:] for r in rows if str(r["package"]).startswith("group:")}
        body = render(
            lang, rows, {g: m for g, m in groups[lang].items() if g in used}, manifest_sha
        )
        (OUT / f"{lang}.json").write_bytes(body)
        kept = json.loads(body)["rows"]
        sources = sum(1 for r in kept if r[0] == "source")
        table.append(
            f"| `{lang}.json` | {sources} | {len(kept) - sources} "
            f"| `{hashlib.sha256(body).hexdigest()}` |"
        )
        print(f"{lang}: {sources} sources, {len(kept) - sources} sinks, {len(body)} bytes")
        for what, count in dropped[lang].most_common():
            print(f"    left out: {count} x {what}")
    (OUT / MANIFEST).write_bytes(manifest)
    (OUT / "LICENSE-codeql.txt").write_bytes(licences["codeql"])
    (OUT / "LICENSE-pysa.txt").write_bytes(licences["pysa"])
    pysa_files = sum(1 for origin, _, _ in wanted if origin == "pysa")
    readme = README.format(
        codeql_repo=CODEQL_REPO,
        codeql_commit=CODEQL_COMMIT,
        codeql_date=CODEQL_DATE,
        pysa_repo=PYSA_REPO,
        pysa_commit=PYSA_COMMIT,
        pysa_date=PYSA_DATE,
        file_count=len(hashed),
        codeql_files=len(wanted) - pysa_files,
        pysa_files=pysa_files,
        manifest=MANIFEST,
        manifest_sha=manifest_sha,
        table="\n".join(table),
    )
    (OUT / "README.md").write_bytes(readme.encode("utf-8"))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path(tempfile.gettempdir()) / "secflash-model-data",
        help="where downloads are kept between runs",
    )
    parser.add_argument(
        "--update", action="store_true", help="print the new MANIFEST_SHA256 for new commits"
    )
    args = parser.parse_args()
    return build(args.cache, args.update)


if __name__ == "__main__":
    sys.exit(main())
