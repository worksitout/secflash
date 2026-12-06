"""Uploaded files: what kinds there are, the limits a zip must stay inside, and the first look at
one (is it really a zip, how many files does it name, which kind is it). The look reads only the
archive's index, never a file inside it, and refuses an index that is too large before Python's
zipfile loads it, so neither the api nor the worker can be made to hold a huge list in memory.

Uses: zipfile, struct. Used by: app.services.uploads (on arrival), worker.jobs.uploads (again
before unpacking: the worker never trusts what the api stored).
"""

import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

REPO_ZIP = "repo_zip"
APK = "apk"
IPA = "ipa"
BUILD_KINDS = (APK, IPA)
KINDS = (REPO_ZIP, *BUILD_KINDS)
LABEL = {REPO_ZIP: "Repo zip", APK: "Android build (APK)", IPA: "iOS build (IPA)"}
# What a code scan of an uploaded repo zip stores where a linked repo's name would be (the SBOM's
# repo, the start of a finding's place).
ZIP_CODE = "upload"


def code_source(repo: str | None, zipped: bool) -> str:
    """What names the code an app has: its linked repo, ZIP_CODE for an app whose code came as
    an uploaded repo zip (it has code and no repo), "" for an app with no code. zipped: a repo
    zip was uploaded for the app at some time. Not "the newest upload is a repo zip"
    (apps.upload_kind): a mobile build uploaded afterwards doesn't take the code away."""
    return repo or (ZIP_CODE if zipped else "")


MB = 1024 * 1024
# The limits of one archive. Over any of them the whole archive is refused, unpacked or not.
MAX_ENTRIES = 50_000  # files and folders named in the index
MAX_INDEX_BYTES = 16 * MB  # the index itself (names and sizes)
MAX_TOTAL_BYTES = 500 * MB  # everything unpacked, together
MAX_RATIO = 100  # unpacked size over archive size...
RATIO_FLOOR_BYTES = 20 * MB  # ...asked only once more than this would be unpacked
# One file over this is left out (and counted), the rest is still read.
MAX_FILE_BYTES = 100 * MB
MAX_PATH_CHARS = 1024
MAX_PATH_DEPTH = 64

ZIP_MAGIC = b"PK\x03\x04"
_EOCD = b"PK\x05\x06"
_EOCD_SIZE = 22
_EOCD_SEARCH = _EOCD_SIZE + 0xFFFF  # the record plus the longest comment it can carry
_IPA_APP = re.compile(r"^Payload/[^/]+\.app/Info\.plist$")

NOT_A_ZIP = "This file is not a zip archive."
EMPTY_ZIP = "This zip is empty: there is nothing to read in it."
DAMAGED = "This zip is damaged and can't be read."
TOO_MANY = (
    f"This zip names more than {MAX_ENTRIES:,} files. Leave out node_modules, build folders and "
    "the like, and upload it again."
)
AAB = (
    "This is an Android App Bundle (.aab). Upload the APK built from it instead: a bundle is "
    "what the store repackages, not what a phone installs."
)


class UploadRefused(Exception):
    """Why a file isn't accepted, in plain words. Never holds anything from inside the file."""


@dataclass(frozen=True)
class Index:
    entries: int
    names: tuple[str, ...]


def index_size(path: Path) -> tuple[int, int]:
    """(entries, index bytes) from the end-of-archive record, read from the file's last bytes.
    UploadRefused when there is no such record, or it points at a zip64 index (only archives
    over 4 GB or 65,535 files need one, and both are over the limits anyway)."""
    size = path.stat().st_size
    if size < _EOCD_SIZE:
        raise UploadRefused(NOT_A_ZIP)
    with path.open("rb") as f:
        if f.read(4) != ZIP_MAGIC:
            # An empty zip starts with the end record itself; everything else is not a zip.
            f.seek(0)
            raise UploadRefused(EMPTY_ZIP if f.read(4) == _EOCD else NOT_A_ZIP)
        f.seek(max(0, size - _EOCD_SEARCH))
        tail = f.read()
    at = tail.rfind(_EOCD)
    if at < 0 or len(tail) - at < _EOCD_SIZE:
        raise UploadRefused(DAMAGED)
    _, _, _, entries, index_bytes, index_at = struct.unpack("<HHHHII", tail[at + 4 : at + 20])
    if entries == 0xFFFF or index_bytes == 0xFFFFFFFF or index_at == 0xFFFFFFFF:
        raise UploadRefused(TOO_MANY)
    if index_at + index_bytes > size:
        raise UploadRefused(DAMAGED)
    return entries, index_bytes


def read_index(path: Path) -> Index:
    """The names in a zip's index, after the cheap size checks. Reads no file content."""
    entries, index_bytes = index_size(path)
    if entries > MAX_ENTRIES or index_bytes > MAX_INDEX_BYTES:
        raise UploadRefused(TOO_MANY)
    if entries == 0:
        raise UploadRefused(EMPTY_ZIP)
    try:
        with zipfile.ZipFile(path) as z:
            names = tuple(z.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as exc:
        raise UploadRefused(DAMAGED) from exc
    if len(names) > MAX_ENTRIES:
        raise UploadRefused(TOO_MANY)
    return Index(entries=len(names), names=names)


def kind_of(index: Index) -> str:
    """Which kind of upload the archive is, from what its index names: an APK carries a compiled
    manifest and code or resources at its top, an IPA one app folder under Payload/; anything
    else is read as a repo."""
    names = set(index.names)
    if "AndroidManifest.xml" in names and ({"classes.dex", "resources.arsc"} & names):
        return APK
    if any(_IPA_APP.match(n) for n in names):
        return IPA
    if "BundleConfig.pb" in names and "base/manifest/AndroidManifest.xml" in names:
        raise UploadRefused(AAB)
    return REPO_ZIP


def check_wanted(kind: str, wanted: str) -> None:
    """The file's content against what the person said it is."""
    if wanted == "repo_zip" and kind != REPO_ZIP:
        raise UploadRefused(
            f"This file is an {LABEL[kind]}, not a repo zip. Upload it as a mobile build."
        )
    if wanted == "build" and kind not in BUILD_KINDS:
        raise UploadRefused(
            "This zip is not a mobile build: it holds no Android manifest and no iOS app folder. "
            "Upload an .apk or .ipa file, or upload this as a repo zip."
        )
