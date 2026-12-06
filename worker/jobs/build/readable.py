"""Turns an unpacked mobile build into a folder of files that can be read as text: the readable
tree. Text files (web assets of Capacitor and Cordova, a plain JavaScript bundle of React Native
or Expo, config and JSON files, source maps) are copied as they are. Of compiled files the
printable strings are written out, one per line (classes.dex, resources.arsc, a Hermes
bytecode bundle, Flutter's libapp.so or App.framework/App, the iOS app's own binary); the
Java source jadx makes of an Android build's dex files is added by worker.jobs.build.decompile.
Media, fonts and other libraries are left out. Nothing is run.

The tree is what the key rules, the address look-up and the text readers of the code scan
(worker.jobs.code_text) are given. origin() maps a file in it back to the build's own path.

Uses: mmap, shutil. Used by: worker.jobs.build (apk, decompile, ipa, finds, run).
"""

import mmap
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

MB = 1024 * 1024
MAX_COPY_BYTES = 32 * MB  # one text file copied as it is
MAX_STRINGS_OUT = 48 * MB  # strings written for one compiled file
MAX_TREE_BYTES = 300 * MB
MAX_FILES = 5000
MIN_RUN = 6
STRINGS_SUFFIX = ".strings.txt"
HERMES_MAGIC = bytes.fromhex("c61fbc03c103191f")
TEXT_EXT = {
    ".js", ".mjs", ".cjs", ".ts", ".json", ".html", ".htm", ".xml", ".txt", ".properties",
    ".map", ".plist", ".strings", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".config", ".sql", ".graphql", ".pem", ".key",
}  # fmt: skip
BUNDLE_EXT = {".bundle", ".jsbundle"}
# Files that would tell a scanner what to skip are not taken from a build.
NOT_COPIED = {".gitleaks.toml", ".gitleaksignore", ".secflashignore", ".gitignore"}
_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_RUN)
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_RUN)


@dataclass
class Readable:
    root: Path
    # readable path -> (the build's own path, "text" or "strings")
    files: dict[str, tuple[str, str]] = field(default_factory=dict)
    bytes: int = 0
    left_out: int = 0  # text or compiled files skipped for a cap

    def origin(self, rel: str) -> str:
        """The build's own path a readable file came from."""
        return self.files.get(rel, (rel, "text"))[0]

    def is_strings(self, rel: str) -> bool:
        return self.files.get(rel, ("", "text"))[1] == "strings"

    def room(self, size: int) -> bool:
        if len(self.files) >= MAX_FILES or self.bytes + size > MAX_TREE_BYTES:
            self.left_out += 1
            return False
        return True


def is_hermes(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(len(HERMES_MAGIC)) == HERMES_MAGIC


def is_text_name(name: str) -> bool:
    lower = name.lower()
    return Path(lower).suffix in TEXT_EXT or lower.startswith(".env")


def add_text(out: Readable, src: Path, rel: str, *, as_name: str | None = None) -> None:
    """Copy one text file into the tree, under its own path (or as_name)."""
    size = src.stat().st_size
    if rel.rsplit("/", 1)[-1].lower() in NOT_COPIED:
        return
    if size > MAX_COPY_BYTES:
        out.left_out += 1
        return
    if not out.room(size):
        return
    dest_rel = as_name or rel
    dest = out.root / dest_rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    out.files[dest_rel] = (rel, "text")
    out.bytes += size


def add_content(out: Readable, text: str, rel: str, *, as_name: str | None = None) -> None:
    """Write text we produced (a decoded manifest, a plist as JSON) into the tree under the
    build's path (or as_name)."""
    data = text.encode("utf-8")
    if not out.room(len(data)):
        return
    dest_rel = as_name or rel
    dest = out.root / dest_rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    out.files[dest_rel] = (rel, "text")
    out.bytes += len(data)


def add_strings(out: Readable, src: Path, rel: str) -> None:
    """Write the printable strings of a compiled file, one per line."""
    if src.stat().st_size == 0 or not out.room(0):
        return
    dest_rel = rel + STRINGS_SUFFIX
    dest = out.root / dest_rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    written = strings_to(src, dest)
    out.files[dest_rel] = (rel, "strings")
    out.bytes += written


def strings_to(src: Path, dest: Path, cap: int = MAX_STRINGS_OUT) -> int:
    """Runs of printable characters in src (plain and two-byte), written to dest. The file is
    mapped, not loaded, so a large library costs no memory. Returns the bytes written."""
    written = 0
    with (
        src.open("rb") as f,
        mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data,
        dest.open("w", encoding="utf-8", newline="\n") as sink,
    ):
        for pattern, encoding in ((_ASCII, "ascii"), (_WIDE, "utf-16-le")):
            for m in pattern.finditer(data):
                line = m.group().decode(encoding, "replace")
                written += len(line) + 1
                if written > cap:
                    return written
                sink.write(line + "\n")
    return written


def add_bundle(out: Readable, src: Path, rel: str) -> str:
    """A JavaScript bundle: copied as .js when it is plain text, its strings when it is Hermes
    bytecode. Returns "hermes" or "plain"."""
    if is_hermes(src):
        add_strings(out, src, rel)
        return "hermes"
    add_text(out, src, rel, as_name=rel if rel.lower().endswith(".js") else rel + ".js")
    return "plain"
