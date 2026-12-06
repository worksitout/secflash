"""Tests for the safe unpacker of uploaded zips (worker.jobs.uploads.unpack) and the first look
at an archive (core.uploads), against hostile archives built here: paths that leave the folder,
symlinks and device entries, zip bombs, too many files, a nested archive, a wrong size in the
index, a password flag, and files that only pretend to be zips. Nothing may ever be written
outside the folder the unpacker was given.

Uses: tests.upload_helpers, zipfile. Used by: pytest.
"""

import os
import struct
from pathlib import Path

import pytest

from core import uploads as rules
from core.uploads import UploadRefused
from tests.upload_helpers import (
    device,
    entry,
    on_disk,
    patch_index,
    symlink,
    write_zip,
    zip_bytes,
)
from worker.jobs.uploads.unpack import safe_parts, unpack


@pytest.fixture
def jail(tmp_path: Path) -> Path:
    """The unpacker's folder sits alone in this one: anything else appearing here escaped."""
    (tmp_path / "jail").mkdir()
    return tmp_path / "jail"


def _unpack(jail: Path, files: object, **kw: bool) -> tuple[object, Path]:
    archive = jail.parent / "upload.zip"
    if isinstance(files, bytes):
        archive.write_bytes(files)
    else:
        write_zip(archive, files)  # type: ignore[arg-type]
    dest = jail / "tree"
    return unpack(archive, dest, **kw), dest


def _nothing_escaped(jail: Path) -> None:
    assert {p.name for p in jail.iterdir()} <= {"tree"}
    assert {p.name for p in jail.parent.iterdir()} <= {"jail", "upload.zip"}


@pytest.mark.parametrize(
    "name",
    [
        "../evil.txt",
        "a/../../evil.txt",
        "a/b/../../../evil.txt",
        "..\\evil.txt",
        "a\\..\\..\\evil.txt",
        "/etc/passwd",
        "\\Windows\\evil.txt",
        "//server/share/evil.txt",
        "\\\\server\\share\\evil.txt",
        "C:/evil.txt",
        "C:\\evil.txt",
        "c:evil.txt",
    ],
)
def test_a_path_that_leaves_the_folder_refuses_the_whole_archive(jail: Path, name: str) -> None:
    with pytest.raises(UploadRefused, match="outside its own folder"):
        _unpack(jail, [("ok.txt", "fine"), (name, "evil")])
    # Names are checked before anything is written: not even the harmless file is there.
    assert not on_disk(jail)
    _nothing_escaped(jail)


def test_safe_parts() -> None:
    assert safe_parts("src/app/main.py") == ("src", "app", "main.py")
    assert safe_parts("./src//main.py") == ("src", "main.py")
    assert safe_parts("win\\made\\zip.txt") == ("win", "made", "zip.txt")
    assert safe_parts("") is None and safe_parts("./") is None
    # Left out, not refused: odd characters, a path too deep or too long.
    assert safe_parts("a/b:stream") is None and safe_parts("a/con?.txt") is None
    assert safe_parts("/".join("d" * 3 for _ in range(rules.MAX_PATH_DEPTH + 1))) is None
    assert safe_parts("x" * (rules.MAX_PATH_CHARS + 1)) is None
    for bad in ("..", "a/..", "../a", "/a", "C:a"):
        with pytest.raises(UploadRefused):
            safe_parts(bad)


def test_symlinks_and_device_files_are_never_created(jail: Path) -> None:
    outside = jail.parent / "secret.txt"
    outside.write_text("outside")
    out, dest = _unpack(
        jail,
        [
            ("real.txt", "kept"),
            symlink("link.txt", str(outside)),
            symlink("dir", "/etc"),
            ("dir/passwd", "written inside the tree, not through a link"),
            device("dev/null"),
            (entry("pipe", mode=0o010644), b""),
            (entry("sock", mode=0o140644), b""),
        ],
    )
    assert on_disk(dest) == {"real.txt", "dir/passwd"}
    assert out.skipped == {"link": 2, "special": 3}  # type: ignore[attr-defined]
    assert not any(p.is_symlink() for p in dest.rglob("*"))
    assert outside.read_text() == "outside"
    outside.unlink()
    _nothing_escaped(jail)


def test_a_zip_bomb_is_refused_before_anything_is_written(jail: Path) -> None:
    bomb = zip_bytes({"zeros.bin": b"\0" * (30 * rules.MB), "readme.txt": "hi"})
    assert len(bomb) < rules.MB  # 30 MB of zeros packs to a few KB
    with pytest.raises(UploadRefused, match="zip bomb"):
        _unpack(jail, bomb)
    assert not on_disk(jail)


def test_many_small_bombs_add_up(jail: Path) -> None:
    # No single file is large; together they pass the ratio.
    files = {f"part{i}.bin": b"\0" * (3 * rules.MB) for i in range(10)}
    with pytest.raises(UploadRefused, match="zip bomb"):
        _unpack(jail, files)
    assert not on_disk(jail)


def test_total_size_cap(jail: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules, "MAX_TOTAL_BYTES", 1000)
    with pytest.raises(UploadRefused, match="zip bomb"):
        _unpack(jail, {"a.bin": os.urandom(600), "b.bin": os.urandom(600)})
    assert not on_disk(jail)


def test_a_small_repetitive_archive_is_not_a_bomb(jail: Path) -> None:
    # Under RATIO_FLOOR_BYTES unpacked: a tiny zip of a repetitive lockfile is fine.
    out, dest = _unpack(jail, {"lock.json": b"{}\n" * 400_000})
    assert on_disk(dest) == {"lock.json"} and out.bytes == 1_200_000  # type: ignore[attr-defined]


def test_a_size_that_lies_is_refused(jail: Path) -> None:
    """The index says 10 bytes; the stored data unpacks to a megabyte. zipfile stops at what
    the index says and the checksum then doesn't match."""
    raw = patch_index(zip_bytes({"big.bin": b"A" * rules.MB}), "big.bin", size=10)
    with pytest.raises(UploadRefused, match="checksums"):
        _unpack(jail, raw)
    assert all(p.stat().st_size <= 10 for p in jail.rglob("*") if p.is_file())


def test_one_file_over_the_cap_is_left_out(jail: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules, "MAX_FILE_BYTES", 100)
    out, dest = _unpack(jail, {"small.txt": "ok", "video.bin": os.urandom(500)})
    assert on_disk(dest) == {"small.txt"}
    assert out.skipped == {"too_big": 1} and out.files == 1  # type: ignore[attr-defined]


def test_too_many_files(jail: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules, "MAX_ENTRIES", 10)
    with pytest.raises(UploadRefused, match="more than"):
        _unpack(jail, {f"f{i}.txt": "x" for i in range(11)})
    assert not on_disk(jail)


def test_an_index_that_claims_zip64_or_overruns_is_refused(tmp_path: Path) -> None:
    raw = bytearray(zip_bytes({"a.txt": "x"}))
    end = raw.rfind(b"PK\x05\x06")
    huge = bytearray(raw)
    struct.pack_into("<H", huge, end + 10, 0xFFFF)  # entries in total
    path = tmp_path / "x.zip"
    path.write_bytes(huge)
    with pytest.raises(UploadRefused, match="more than"):
        rules.read_index(path)
    over = bytearray(raw)
    struct.pack_into("<I", over, end + 12, len(raw) * 2)  # the index is larger than the file
    path.write_bytes(over)
    with pytest.raises(UploadRefused, match="damaged"):
        rules.read_index(path)


def test_an_index_too_large_is_never_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rules, "MAX_INDEX_BYTES", 64)
    path = write_zip(tmp_path / "x.zip", {f"a-long-file-name-{i}.txt": "x" for i in range(4)})
    opened = []
    monkeypatch.setattr(rules.zipfile, "ZipFile", lambda *a, **k: opened.append(a))
    with pytest.raises(UploadRefused, match="more than"):
        rules.read_index(path)
    assert not opened


def test_a_nested_archive_is_one_more_file(jail: Path) -> None:
    inner = zip_bytes([("../../evil.txt", "evil"), ("deep.txt", "x")])
    out, dest = _unpack(jail, {"vendor/inner.zip": inner, "a.txt": "a"})
    assert on_disk(dest) == {"vendor/inner.zip", "a.txt"}
    assert (dest / "vendor" / "inner.zip").read_bytes() == inner  # stored as it came, unopened
    _nothing_escaped(jail)


@pytest.mark.parametrize(
    "content",
    [
        b"\x89PNG\r\n\x1a\n" + b"\0" * 200,  # an image renamed .zip
        b"just some text, renamed to .zip" * 10,
        b"\x1f\x8b\x08\x00" + b"\0" * 200,  # a .tar.gz
        b"Rar!\x1a\x07\x00" + b"\0" * 200,
        b"",
        b"PK",
    ],
)
def test_not_a_zip(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "renamed.zip"
    path.write_bytes(content)
    with pytest.raises(UploadRefused, match="not a zip"):
        rules.read_index(path)
    with pytest.raises(UploadRefused, match="not a zip"):
        unpack(path, tmp_path / "tree")
    assert not (tmp_path / "tree").exists()


def test_zip_magic_with_garbage_behind_it(tmp_path: Path) -> None:
    path = tmp_path / "fake.zip"
    path.write_bytes(rules.ZIP_MAGIC + os.urandom(4000))
    with pytest.raises(UploadRefused, match="damaged"):
        rules.read_index(path)
    # A real zip cut short: the index at its end is gone.
    path.write_bytes(zip_bytes({"a.txt": "x" * 5000})[:-40])
    with pytest.raises(UploadRefused, match="damaged"):
        rules.read_index(path)


def test_empty_zip(tmp_path: Path) -> None:
    path = tmp_path / "empty.zip"
    path.write_bytes(zip_bytes({}))
    with pytest.raises(UploadRefused, match="empty"):
        rules.read_index(path)


def test_password_protected_entries_are_left_out(jail: Path) -> None:
    raw = patch_index(zip_bytes({"open.txt": "ok", "locked.txt": "x"}), "locked.txt", flags=0x1)
    out, dest = _unpack(jail, raw)
    assert on_disk(dest) == {"open.txt"}
    assert out.skipped == {"password_protected": 1}  # type: ignore[attr-defined]


def test_git_folder_mac_copies_and_repeats_are_left_out(jail: Path) -> None:
    out, dest = _unpack(
        jail,
        [
            ("src/a.py", "first"),
            ("src/a.py", "second"),
            (".git/config", "[core]\n\tfsmonitor = touch /tmp/pwned\n"),
            ("sub/.git/hooks/pre-commit", "#!/bin/sh\n"),
            ("__MACOSX/src/._a.py", "mac"),
            (".DS_Store", "mac"),
            ("src", "a file where a folder already is"),
        ],
    )
    assert on_disk(dest) == {"src/a.py"}
    assert (dest / "src" / "a.py").read_text() == "first"
    assert out.skipped == {"duplicate": 2, "git_folder": 2}  # type: ignore[attr-defined]


def test_single_top_folder_is_where_reading_starts(jail: Path) -> None:
    out, dest = _unpack(jail, {"shop-main/package.json": "{}", "shop-main/src/i.js": "1"})
    assert out.root == dest / "shop-main"  # type: ignore[attr-defined]
    assert on_disk(out.root) == {"package.json", "src/i.js"}  # type: ignore[attr-defined]
    assert out.files == 2  # type: ignore[attr-defined]


def test_a_build_file_keeps_its_top(jail: Path) -> None:
    out, dest = _unpack(jail, {"Payload/App.app/Info.plist": "x"}, single_top=False)
    assert out.root == dest  # type: ignore[attr-defined]


@pytest.mark.skipif(os.name == "nt", reason="Windows has no execute bit")
def test_nothing_is_executable(jail: Path) -> None:
    _, dest = _unpack(jail, [(entry("run.sh", mode=0o100777), "#!/bin/sh\necho hi\n")])
    assert not os.access(dest / "run.sh", os.X_OK)
    assert (dest / "run.sh").stat().st_mode & 0o7000 == 0  # no setuid, setgid or sticky bit


def test_kind_comes_from_content_not_from_the_name() -> None:
    def kind(*names: str) -> str:
        return rules.kind_of(rules.Index(len(names), names))

    assert kind("AndroidManifest.xml", "classes.dex", "res/x.xml") == rules.APK
    assert kind("AndroidManifest.xml", "resources.arsc") == rules.APK
    assert kind("Payload/Shop.app/Info.plist", "Payload/Shop.app/Shop") == rules.IPA
    # A repo holds its manifest as source, deeper down; a lone manifest is no build.
    assert kind("app/src/main/AndroidManifest.xml", "build.gradle") == rules.REPO_ZIP
    assert kind("AndroidManifest.xml", "README.md") == rules.REPO_ZIP
    assert kind("Payload/notes.txt") == rules.REPO_ZIP
    with pytest.raises(UploadRefused, match="App Bundle"):
        kind("BundleConfig.pb", "base/manifest/AndroidManifest.xml")
    with pytest.raises(UploadRefused, match="not a repo zip"):
        rules.check_wanted(rules.APK, "repo_zip")
    with pytest.raises(UploadRefused, match="not a mobile build"):
        rules.check_wanted(rules.REPO_ZIP, "build")
    rules.check_wanted(rules.IPA, "build")
    rules.check_wanted(rules.REPO_ZIP, "repo_zip")
