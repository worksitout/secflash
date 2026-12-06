"""A small fake IMAP server over TLS for the DMARC reports tests: a self-signed certificate for
127.0.0.1, one user, folders of mails with UIDs, and only the commands SecFlash sends
(CAPABILITY, LOGIN, SELECT, EXAMINE, UID SEARCH, UID FETCH, LIST, CREATE, UID MOVE, LOGOUT). It
records every command, so a test can check that nothing was marked seen or deleted.
Uses: socket, ssl, threading, cryptography. Used by: tests/test_dmarc_imap.py, test_dmarc_job.py.
"""

import datetime
import ipaddress
import re
import socket
import ssl
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')


def _self_signed(folder: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake imap")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _args(text: str) -> list[str]:
    return [
        (q.replace('\\"', '"').replace("\\\\", "\\") if q or plain == "" else plain)
        for q, plain in _TOKEN.findall(text)
    ]


@dataclass
class FakeImap:
    user: str = "dmarc-reports"
    password: str = "mailbox-password-123"
    folders: dict[str, dict[int, bytes]] = field(default_factory=lambda: {"INBOX": {}})
    uidvalidity: int = 4_000_000_001  # past a signed 32-bit number, like real servers
    can_move: bool = True
    commands: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        cert, key = _self_signed(Path(self._tmp.name))
        self.cafile = str(cert)
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(str(cert), str(key))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def client_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=self.cafile)

    def __enter__(self) -> "FakeImap":
        self._thread.start()
        return self

    def __exit__(
        self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        self._stop = True
        self._sock.close()
        self._thread.join(timeout=5)
        self._tmp.cleanup()

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            try:
                with self._ctx.wrap_socket(conn, server_side=True) as tls:
                    self._session(tls)
            except (OSError, ssl.SSLError):
                continue

    def _session(self, tls: ssl.SSLSocket) -> None:
        caps = "IMAP4rev1" + (" MOVE" if self.can_move else "")
        reader = tls.makefile("rb")
        tls.sendall(b"* OK fake imap ready\r\n")
        folder = ""
        while True:
            line = reader.readline()
            if not line:
                return
            text = line.decode().rstrip("\r\n")
            tag, _, rest = text.partition(" ")
            cmd, _, tail = rest.partition(" ")
            cmd = cmd.upper()
            if cmd == "UID":
                sub, _, tail = tail.partition(" ")
                cmd = f"UID {sub.upper()}"
            self.commands.append(cmd)  # the command only, never its arguments (the password)
            out = b""
            if cmd == "CAPABILITY":
                out = f"* CAPABILITY {caps}\r\n{tag} OK done\r\n".encode()
            elif cmd == "LOGIN":
                user, pw = (_args(tail) + ["", ""])[:2]
                ok = user == self.user and pw == self.password
                said = f"{tag} OK in\r\n" if ok else f"{tag} NO [AUTHENTICATIONFAILED] no\r\n"
                out = said.encode()
            elif cmd in ("SELECT", "EXAMINE"):
                name = _args(tail)[0]
                if name not in self.folders:
                    out = f"{tag} NO no such folder\r\n".encode()
                else:
                    folder = name
                    n = len(self.folders[name])
                    mode = "READ-ONLY" if cmd == "EXAMINE" else "READ-WRITE"
                    out = (
                        f"* {n} EXISTS\r\n* OK [UIDVALIDITY {self.uidvalidity}] ok\r\n"
                        f"{tag} OK [{mode}] done\r\n"
                    ).encode()
            elif cmd == "UID SEARCH":
                low = int(tail.split()[1].split(":")[0])
                uids = sorted(self.folders[folder])
                found = [u for u in uids if u >= low] or uids[-1:]
                out = f"* SEARCH {' '.join(map(str, found))}\r\n{tag} OK done\r\n".encode()
            elif cmd == "UID FETCH":
                uid = int(tail.split()[0])
                cap = int(re.search(r"<0\.(\d+)>", tail).group(1))  # type: ignore[union-attr]
                body = self.folders[folder][uid][:cap]
                seq = sorted(self.folders[folder]).index(uid) + 1
                out = f"* {seq} FETCH (UID {uid} BODY[]<0> {{{len(body)}}}\r\n".encode()
                out += body + f")\r\n{tag} OK done\r\n".encode()
            elif cmd == "LIST":
                name = _args(tail)[1]
                out = (f'* LIST () "/" "{name}"\r\n' if name in self.folders else "").encode()
                out += f"{tag} OK done\r\n".encode()
            elif cmd == "CREATE":
                self.folders.setdefault(_args(tail)[0], {})
                out = f"{tag} OK done\r\n".encode()
            elif cmd == "UID MOVE":
                uid_text, target = tail.split(" ", 1)
                mail = self.folders[folder].pop(int(uid_text))
                self.folders[_args(target)[0]][int(uid_text)] = mail
                out = f"{tag} OK done\r\n".encode()
            elif cmd == "LOGOUT":
                tls.sendall(f"* BYE\r\n{tag} OK bye\r\n".encode())
                return
            else:
                out = f"{tag} BAD unknown\r\n".encode()
            tls.sendall(out)
