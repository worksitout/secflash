"""Tests for how host-audit's log watch reads a file on (logread.py): only whole new lines or
records, a rotated file is never read twice, a file that got shorter or was replaced with no
rotated copy next to it is reported as cut and not read again, an old rotated copy doesn't excuse
one, a file that is far behind gives only its newest part, and a file that can't be opened says so.

Uses: infra/host-audit/logread.py, tests.event_watch_helpers. Used by: pytest.
"""

import os
import time
from pathlib import Path
from typing import Any

import pytest

from tests.event_watch_helpers import add, load, put

# Marks are stamped later than any file made here, so only a copy the test dates on purpose
# counts as rotated since the last look.
NOW = time.time() + 1000


@pytest.fixture
def logread() -> Any:
    return load("logread")


def test_only_whole_new_lines_are_read(tmp_path: Path, logread: Any) -> None:
    log = put(tmp_path, "auth.log", b"one\ntwo\nthr")
    first = logread.read_new(log, None, NOW)
    assert first.data == b"one\ntwo\n" and not first.cut
    assert logread.read_new(log, first.mark, NOW).data == b""
    add(tmp_path, "auth.log", b"ee\nfour\n")
    second = logread.read_new(log, first.mark, NOW)
    assert second.data == b"three\nfour\n"
    assert second.mark["offset"] == log.stat().st_size


def test_a_missing_file_is_none_and_one_that_cannot_be_opened_says_so(
    tmp_path: Path, logread: Any
) -> None:
    assert logread.read_new(tmp_path / "auth.log", None, NOW) is None
    (tmp_path / "auth.log").mkdir()
    with pytest.raises(logread.Unreadable):
        logread.read_new(tmp_path / "auth.log", None, NOW)


def test_a_renamed_file_is_finished_and_the_new_one_read_from_its_start(
    tmp_path: Path, logread: Any
) -> None:
    log = put(tmp_path, "auth.log", b"old 1\n")
    mark = logread.read_new(log, None, NOW).mark
    add(tmp_path, "auth.log", b"old 2\n")
    log.rename(tmp_path / "auth.log.1")  # logrotate's default: rename, then a new file
    put(tmp_path, "auth.log", b"new 1\n")
    got = logread.read_new(log, mark, NOW + 300)
    assert got.data == b"old 2\nnew 1\n" and not got.cut
    assert logread.read_new(log, got.mark, NOW + 600).data == b""


def test_a_file_copied_away_and_emptied_is_read_from_its_start(
    tmp_path: Path, logread: Any
) -> None:
    log = put(tmp_path, "auth.log", b"old 1\nold 2\n")
    mark = logread.read_new(log, None, NOW).mark
    copy = put(tmp_path, "auth.log.1", b"old 1\nold 2\n")  # logrotate's copytruncate
    os.utime(copy, (NOW + 60, NOW + 60))
    log.write_bytes(b"new\n")
    got = logread.read_new(log, mark, NOW + 300)
    assert got.data == b"new\n" and not got.cut


@pytest.mark.parametrize("left", [b"", b"old 1\n"])
def test_a_file_that_got_shorter_with_no_copy_is_cut_and_not_read_again(
    tmp_path: Path, logread: Any, left: bytes
) -> None:
    log = put(tmp_path, "auth.log", b"old 1\nintruder was here\n")
    mark = logread.read_new(log, None, NOW).mark
    put(tmp_path, "auth.log.2.gz", b"last week")  # older than the last look: no excuse
    log.write_bytes(left)
    got = logread.read_new(log, mark, NOW + 300)
    assert got.cut and got.data == b""
    add(tmp_path, "auth.log", b"after\n")
    after = logread.read_new(log, got.mark, NOW + 600)
    assert after.data == b"after\n" and not after.cut


def test_a_file_replaced_by_another_with_no_copy_is_cut(tmp_path: Path, logread: Any) -> None:
    log = put(tmp_path, "wtmp", b"x" * 768)
    mark = logread.read_new(log, None, NOW, 384).mark
    put(tmp_path, "wtmp.new", b"y" * 768).replace(log)  # rewritten by a tool that edits it
    assert logread.read_new(log, mark, NOW + 300, 384).cut


def test_records_are_read_whole(tmp_path: Path, logread: Any) -> None:
    log = put(tmp_path, "wtmp", b"a" * 384 + b"b" * 100)
    first = logread.read_new(log, None, NOW, 384)
    assert first.data == b"a" * 384
    add(tmp_path, "wtmp", b"b" * 284)
    assert logread.read_new(log, first.mark, NOW, 384).data == b"b" * 384


def test_a_file_far_behind_gives_only_its_newest_part(
    tmp_path: Path, logread: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logread, "MAX_READ", 20)
    log = put(tmp_path, "auth.log", b"".join(b"line %02d\n" % i for i in range(10)))
    got = logread.read_new(log, None, NOW)
    assert got.data == b"line 08\nline 09\n"  # the read began inside line 07
    assert got.mark["offset"] == log.stat().st_size
