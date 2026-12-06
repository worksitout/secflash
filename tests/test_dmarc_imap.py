"""Tests for the DMARC reports mailbox connection against a fake IMAP server over TLS, without a
database: it connects only through the SSRF guard (a local server is refused unless the dev-only
switch is on), checks the certificate, logs in, opens the folder read-only, lists only new mails,
fetches them without marking them seen, refuses a mail past the size cap and an answer that
announces more than allowed, and moves a mail only on request.

Uses: tests.fake_imap, worker.jobs.dmarc.imap. Used by: pytest.
"""

import ssl

import pytest

from tests.fake_imap import FakeImap
from worker.jobs.dmarc import imap
from worker.jobs.dmarc.imap import MailboxError, connect

MAIL = b"From: a@example.com\r\nSubject: report\r\n\r\nhello\r\n"


def _open(server: FakeImap) -> imap.ReportBox:
    return connect("127.0.0.1", server.port, context=server.client_context())


def test_a_local_server_is_refused_without_the_dev_switch() -> None:
    with FakeImap() as server, pytest.raises(MailboxError, match="can't connect"):
        _open(server)


def test_a_certificate_nobody_signed_is_refused(allow_local: None) -> None:
    with FakeImap() as server, pytest.raises(MailboxError, match="certificate"):
        connect("127.0.0.1", server.port, context=ssl.create_default_context())


def test_read_new_mails_without_changing_the_mailbox(allow_local: None) -> None:
    folders = {"INBOX": {}, "DMARC": {3: MAIL, 7: MAIL + b"two", 9: MAIL + b"three"}}
    with FakeImap(folders=folders) as server:
        box = _open(server)
        box.login(server.user, server.password)
        opened = box.open("DMARC")
        assert opened.messages == 3 and opened.uidvalidity == server.uidvalidity
        assert box.uids_after(3) == [7, 9]
        assert box.uids_after(9) == []  # "10:*" still matches the newest mail; it is dropped
        assert box.fetch(7) == MAIL + b"two"
        box.close()
    assert "EXAMINE" in server.commands and "SELECT" not in server.commands
    assert not {"STORE", "UID STORE", "EXPUNGE", "UID MOVE"} & set(server.commands)
    assert server.folders["DMARC"].keys() == {3, 7, 9}


def test_a_wrong_password_or_folder_says_so(allow_local: None) -> None:
    with FakeImap() as server:
        box = _open(server)
        with pytest.raises(MailboxError, match="refused the user name or password"):
            box.login(server.user, "wrong")
        box.login(server.user, server.password)
        with pytest.raises(MailboxError, match="folder Nope"):
            box.open("Nope")
        box.close()


def test_mails_past_the_cap_are_skipped(allow_local: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(imap, "MAX_MAIL", 10)
    with FakeImap(folders={"INBOX": {1: MAIL}}) as server:
        box = _open(server)
        box.login(server.user, server.password)
        box.open("INBOX")
        assert box.fetch(1) is None
        box.close()


def test_an_answer_larger_than_allowed_is_cut_off(
    allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(imap, "MAX_LITERAL", 10)
    with FakeImap(folders={"INBOX": {1: MAIL}}) as server:
        box = _open(server)
        box.login(server.user, server.password)
        box.open("INBOX")
        with pytest.raises(imap.imaplib.IMAP4.error, match="larger than allowed"):
            box.fetch(1)


def test_move_to_the_done_folder(allow_local: None) -> None:
    with FakeImap(folders={"DMARC": {5: MAIL}}) as server:
        box = _open(server)
        box.login(server.user, server.password)
        box.open("DMARC", readonly=False)
        assert box.can_move() and box.delimiter("DMARC") == "/"
        box.ensure_folder("DMARC/Done")
        box.move(5, "DMARC/Done")
        box.close()
    assert server.folders == {"DMARC": {}, "DMARC/Done": {5: MAIL}}
