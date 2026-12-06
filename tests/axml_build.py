"""Writes Android's compiled XML (the format AndroidManifest.xml has inside an APK) from a small
tree of tuples, so tests can build a tiny APK-shaped file by hand: no real app, no Android SDK.
The build check reads it back with androguard's parser, which this code shares nothing with.

An element is (tag, {attribute: value}, [children]); a child that is a str is text. An
attribute named "android:x" gets the
android namespace; a value is text, True/False (a compiled boolean), an int, or Ref(id) for a
reference to a resource such as @xml/network_security_config. apk() wraps files into a zip.

Uses: struct, tests.upload_helpers. Used by: tests/test_build_check.py.
"""

import struct
from dataclasses import dataclass
from typing import Any

from tests.upload_helpers import zip_bytes

ANDROID_URI = "http://schemas.android.com/apk/res/android"
NONE = 0xFFFFFFFF
# The public ids of the android: attributes the fixtures use (aapt lists them in a resource map).
ATTR_IDS = {
    "name": 0x01010003,
    "permission": 0x01010006,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "scheme": 0x01010027,
    "host": 0x01010028,
    "minSdkVersion": 0x0101020C,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
    "autoVerify": 0x010104EE,
    "networkSecurityConfig": 0x01010527,
}
Element = tuple[str, dict[str, Any], list[Any]]


@dataclass(frozen=True)
class Ref:
    """A reference to a resource by its id, as @xml/... or @string/... compile to."""

    res_id: int


class _Pool:
    def __init__(self, first: list[str]) -> None:
        self.items = list(first)

    def at(self, text: str) -> int:
        if text not in self.items:
            self.items.append(text)
        return self.items.index(text)

    def chunk(self) -> bytes:
        data = b""
        offsets = []
        for item in self.items:
            offsets.append(len(data))
            units = item.encode("utf-16-le")
            data += struct.pack("<H", len(units) // 2) + units + b"\0\0"
        data += b"\0" * (-len(data) % 4)
        header = 28
        start = header + 4 * len(offsets)
        body = b"".join(struct.pack("<I", o) for o in offsets) + data
        return (
            struct.pack("<HHI", 0x0001, header, header + len(body))
            + struct.pack("<IIIII", len(offsets), 0, 0, start, 0)
            + body
        )


def _node(kind: int, body: bytes) -> bytes:
    # Every tree node: type, header size 16, chunk size, line number, comment (none).
    return struct.pack("<HHIII", kind, 16, 16 + len(body), 1, NONE) + body


def _value(pool: _Pool, value: Any) -> bytes:
    """rawValue index, then the typed value: size 8, a zero byte, the type, the data."""
    if isinstance(value, bool):
        return struct.pack("<IHBBI", NONE, 8, 0, 0x12, NONE if value else 0)
    if isinstance(value, Ref):
        return struct.pack("<IHBBI", NONE, 8, 0, 0x01, value.res_id)
    if isinstance(value, int):
        return struct.pack("<IHBBI", NONE, 8, 0, 0x10, value)
    at = pool.at(str(value))
    return struct.pack("<IHBBI", at, 8, 0, 0x03, at)


def _element(pool: _Pool, el: Element) -> bytes:
    tag, attrs, children = el
    rows = b""
    for name, value in attrs.items():
        ns = pool.at(ANDROID_URI) if name.startswith("android:") else NONE
        rows += struct.pack("<II", ns, pool.at(name.removeprefix("android:"))) + _value(pool, value)
    start = struct.pack("<IIHHHHHH", NONE, pool.at(tag), 0x14, 0x14, len(attrs), 0, 0, 0) + rows
    inner = b"".join(
        # Text inside an element (a <domain>'s host name) is a node of its own.
        _node(0x0104, struct.pack("<IHBBI", pool.at(child), 8, 0, 0, 0))
        if isinstance(child, str)
        else _element(pool, child)
        for child in children
    )
    return _node(0x0102, start) + inner + _node(0x0103, struct.pack("<II", NONE, pool.at(tag)))


def axml(root: Element) -> bytes:
    """The tree as one compiled XML file."""
    names = list(ATTR_IDS)
    pool = _Pool(names)  # attribute names first: the resource map lines up with them
    prefix, uri = pool.at("android"), pool.at(ANDROID_URI)
    body = _element(pool, root)
    resource_map = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(names)) + b"".join(
        struct.pack("<I", ATTR_IDS[n]) for n in names
    )
    space = struct.pack("<II", prefix, uri)
    doc = pool.chunk() + resource_map + _node(0x0100, space) + body + _node(0x0101, space)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(doc)) + doc


def manifest(
    app_attrs: dict[str, Any] | None = None,
    parts: list[Element] | None = None,
    permissions: list[str] | None = None,
    package: str = "com.example.shop",
) -> bytes:
    """A compiled AndroidManifest.xml with the given <application> attributes and parts."""
    uses = [("uses-permission", {"android:name": p}, []) for p in permissions or []]
    sdk: Element = ("uses-sdk", {"android:minSdkVersion": 24, "android:targetSdkVersion": 35}, [])
    app: Element = ("application", app_attrs or {}, parts or [])
    root: Element = (
        "manifest",
        {"package": package, "android:versionName": "1.2.3"},
        [sdk, *uses, app],
    )
    return axml(root)


def launcher(name: str = ".MainActivity") -> Element:
    return (
        "activity",
        {"android:name": name, "android:exported": True},
        [
            (
                "intent-filter",
                {},
                [
                    ("action", {"android:name": "android.intent.action.MAIN"}, []),
                    ("category", {"android:name": "android.intent.category.LAUNCHER"}, []),
                ],
            )
        ],
    )


def link_filter(data: list[dict[str, Any]], *, verify: bool = False) -> Element:
    """An intent filter that opens the app from a link (VIEW + BROWSABLE)."""
    return (
        "intent-filter",
        {"android:autoVerify": True} if verify else {},
        [
            ("action", {"android:name": "android.intent.action.VIEW"}, []),
            ("category", {"android:name": "android.intent.category.DEFAULT"}, []),
            ("category", {"android:name": "android.intent.category.BROWSABLE"}, []),
            *[("data", {f"android:{k}": v for k, v in d.items()}, []) for d in data],
        ],
    )


def apk(manifest_bytes: bytes, files: dict[str, bytes | str] | None = None) -> bytes:
    """An APK-shaped zip: the manifest, a small classes.dex, and `files`."""
    base: dict[str, bytes | str] = {
        "AndroidManifest.xml": manifest_bytes,
        "classes.dex": b"dex\n035\0",
    }
    return zip_bytes({**base, **(files or {})})


def binary_blob(*strings: str) -> bytes:
    """Bytes that look like a compiled file: the strings sit between runs of non-text bytes."""
    gap = bytes([0, 1, 2, 3, 0xFF, 0xFE, 0x80, 0])
    return gap + gap.join(s.encode() for s in strings) + gap


def with_signing_block(zipped: bytes, cert_der: bytes) -> bytes:
    """Insert an APK Signing Block (scheme v2) carrying one certificate in front of the zip
    index, as apksigner does, and move the index offset in the end record along."""

    def lp(data: bytes) -> bytes:
        return struct.pack("<I", len(data)) + data

    signed = lp(b"") + lp(lp(cert_der)) + lp(b"")  # digests, certificates, attributes
    signer = lp(signed) + lp(b"") + lp(b"")  # signed data, signatures, public key
    value = struct.pack("<I", 0x7109871A) + lp(lp(signer))
    pairs = struct.pack("<Q", len(value)) + value
    size = len(pairs) + 24
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"
    end = zipped.rfind(b"PK\x05\x06")
    (index_at,) = struct.unpack_from("<I", zipped, end + 16)
    out = bytearray(zipped[:index_at] + block + zipped[index_at:])
    struct.pack_into("<I", out, end + len(block) + 16, index_at + len(block))
    return bytes(out)
