"""The DMARC reports mailbox over IMAP, TLS only. The host is one the user typed, so it goes
through the SSRF guard like every scan target: core.targets.resolve_checked resolves it and refuses
private, loopback, link-local and internal addresses, and the connection goes to the checked
address while TLS still checks the certificate against the host name (no DNS change between check
and connect). Reads never change the mailbox: the folder is opened read-only and mails are fetched
with BODY.PEEK, so nothing is marked seen; only "move read reports" (off by default) moves a mail,
and only where the server has the MOVE command. Nothing is ever deleted. A mail is fetched with a
size cap, and a server that announces a larger answer is cut off.
Uses: imaplib, ssl, socket, core.targets. Used by: worker.jobs.dmarc.run.
"""

import contextlib
import imaplib
import re
import socket
import ssl
from dataclasses import dataclass
from typing import Any

from core.targets import TargetBlocked, resolve_checked
from worker.jobs.dmarc.parse import MAX_MAIL

TIMEOUT = 30.0
MAX_LITERAL = MAX_MAIL + 64 * 1024  # a fetch answer may not announce more than this
MAX_FOLDER = 200
_UIDVALIDITY = re.compile(rb"UIDVALIDITY (\d+)")
_FETCH_UID = re.compile(rb"UID (\d+)")


class MailboxError(Exception):
    """Something the dashboard can show as it is: plain words, never a password."""


class GuardedIMAP(imaplib.IMAP4_SSL):
    """IMAP4 over TLS that connects only to an address the SSRF guard allowed."""

    def __init__(self, host: str, port: int, *, context: ssl.SSLContext, timeout: float) -> None:
        super().__init__(host, port, ssl_context=context, timeout=timeout)

    def _create_socket(self, timeout: float | None) -> ssl.SSLSocket:
        last: OSError | None = None
        for addr in resolve_checked(self.host, self.port):
            try:
                sock = socket.create_connection((addr, self.port), timeout)
            except OSError as exc:
                last = exc
                continue
            return self.ssl_context.wrap_socket(sock, server_hostname=self.host)
        raise last or OSError("no address to connect to")

    def read(self, size: int) -> bytes:
        if size > MAX_LITERAL:
            raise imaplib.IMAP4.error("the server sent an answer larger than allowed")
        return super().read(size)


def quote(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def folder_ok(name: str) -> bool:
    return 0 < len(name) <= MAX_FOLDER and all(32 <= ord(c) < 127 for c in name)


@dataclass
class Opened:
    messages: int
    uidvalidity: int


def _check(typ: str, data: Any, what: str) -> Any:
    if typ != "OK":
        detail = data[0].decode(errors="replace")[:200] if data and data[0] else ""
        raise MailboxError(f"{what}: {detail}" if detail else what)
    return data


class ReportBox:
    """One session with the mailbox: open, log in, open the folder, read, log out."""

    def __init__(self, conn: imaplib.IMAP4) -> None:
        self.conn = conn

    def login(self, user: str, password: str) -> None:
        try:
            self.conn.login(quote(user), password)
        except imaplib.IMAP4.error as exc:
            raise MailboxError("The mail server refused the user name or password") from exc

    def open(self, folder: str, *, readonly: bool = True) -> Opened:
        typ, data = self.conn.select(quote(folder), readonly=readonly)
        _check(typ, data, f"The folder {folder} can't be opened")
        messages = int(data[0]) if data and data[0] and data[0].isdigit() else 0
        validity = 0
        for line in self.conn.untagged_responses.get("OK", []):
            m = _UIDVALIDITY.search(line if isinstance(line, bytes) else b"")
            if m:
                validity = int(m.group(1))
        if not validity:
            typ, data = self.conn.response("UIDVALIDITY")
            if data and data[0]:
                validity = int(data[0])
        return Opened(messages, validity)

    def uids_after(self, last: int) -> list[int]:
        typ, data = self.conn.uid("SEARCH", "UID", f"{last + 1}:*")
        _check(typ, data, "The mail server couldn't list the mails")
        found = (data[0] or b"").split() if data else []
        # "n:*" always matches the newest mail, even when it is older than n.
        return sorted(u for u in (int(x) for x in found if x.isdigit()) if u > last)

    def fetch(self, uid: int) -> bytes | None:
        """The mail, read without marking it seen; None when it is larger than the cap."""
        typ, data = self.conn.uid("FETCH", str(uid), f"(BODY.PEEK[]<0.{MAX_MAIL + 1}>)")
        _check(typ, data, "The mail server couldn't send a mail")
        for part in data or []:
            if isinstance(part, tuple) and len(part) == 2 and _FETCH_UID.search(part[0] or b""):
                body = part[1]
                return None if len(body) > MAX_MAIL else body
        for part in data or []:
            if isinstance(part, tuple) and len(part) == 2:
                body = part[1]
                return None if len(body) > MAX_MAIL else body
        return None

    def can_move(self) -> bool:
        return "MOVE" in getattr(self.conn, "capabilities", ())

    def ensure_folder(self, folder: str) -> None:
        typ, data = self.conn.list('""', quote(folder))
        if typ == "OK" and data and data[0]:
            return
        typ, data = self.conn.create(quote(folder))
        _check(typ, data, f"The folder {folder} can't be made")

    def move(self, uid: int, folder: str) -> None:
        typ, data = self.conn.uid("MOVE", str(uid), quote(folder))
        _check(typ, data, f"A mail couldn't be moved to {folder}")

    def delimiter(self, folder: str) -> str:
        """The server's folder separator ("/" or "."), from LIST."""
        typ, data = self.conn.list('""', quote(folder))
        line = data[0] if typ == "OK" and data and isinstance(data[0], bytes) else b""
        m = re.search(rb'\) "(.)"', line)
        return m.group(1).decode() if m else "/"

    def close(self) -> None:
        with contextlib.suppress(imaplib.IMAP4.error, OSError):
            self.conn.logout()


def connect(host: str, port: int, *, context: ssl.SSLContext | None = None) -> ReportBox:
    """Open a TLS session to the mailbox through the guard. Errors come back as MailboxError with
    words the dashboard can show."""
    ctx = context or ssl.create_default_context()
    try:
        return ReportBox(GuardedIMAP(host, port, context=ctx, timeout=TIMEOUT))
    except TargetBlocked as exc:
        raise MailboxError(f"SecFlash can't connect to {host}: {exc}") from exc
    except ssl.SSLCertVerificationError as exc:
        raise MailboxError(f"The certificate of {host} isn't valid: {exc.verify_message}") from exc
    except ssl.SSLError as exc:
        raise MailboxError(
            f"{host} on port {port} didn't answer over TLS. Use the port for IMAP over TLS, "
            "usually 993."
        ) from exc
    except TimeoutError as exc:
        raise MailboxError(f"{host} on port {port} didn't answer in time") from exc
    except ConnectionRefusedError as exc:
        raise MailboxError(f"{host} refused the connection on port {port}") from exc
    except imaplib.IMAP4.error as exc:
        raise MailboxError(f"{host} didn't answer like a mail server") from exc
    except OSError as exc:
        raise MailboxError(f"{host} can't be reached on port {port}") from exc
