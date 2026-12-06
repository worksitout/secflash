"""A fake SSH server for tests: sends a version banner and one KEXINIT packet that offers the
algorithms a test picks, then closes. Enough for ssh-audit to list what a server offers, with no
real sshd and no crypto.

Uses: socket, threading, struct. Used by: tests/test_server_protections.py.
"""

import os
import socket
import struct
import threading
from collections.abc import Iterator
from contextlib import contextmanager

BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n"


def _namelist(names: list[str]) -> bytes:
    raw = ",".join(names).encode()
    return struct.pack(">I", len(raw)) + raw


def kexinit(kex: list[str], keys: list[str], ciphers: list[str], macs: list[str]) -> bytes:
    payload = bytes([20]) + os.urandom(16)
    for names in (kex, keys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += _namelist(names)
    payload += b"\x00" + struct.pack(">I", 0)
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    body = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack(">I", len(body)) + body


@contextmanager
def fake_ssh(kex: list[str], keys: list[str], ciphers: list[str], macs: list[str]) -> Iterator[int]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    srv.settimeout(0.2)
    stop = threading.Event()
    packet = kexinit(kex, keys, ciphers, macs)

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            with conn:
                try:
                    conn.settimeout(2)
                    conn.sendall(BANNER)
                    conn.recv(256)  # the client's banner
                    conn.sendall(packet)
                    conn.recv(4096)
                except OSError:
                    pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        yield int(srv.getsockname()[1])
    finally:
        stop.set()
        t.join()
        srv.close()
