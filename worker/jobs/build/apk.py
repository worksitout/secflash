"""Reads an unpacked Android build (APK): the manifest and the network security config
(worker.jobs.build.manifest), who signed it (worker.jobs.build.signing), which app framework it
was made with, and fills the readable tree (worker.jobs.build.readable) with what the key rules
and text readers then look at: the decoded manifest, strings of classes*.dex and resources.arsc,
the JavaScript bundle of React Native or Expo (plain, or the strings of a Hermes one), Flutter's
libapp.so strings, the web assets of Capacitor and Cordova, config files and source maps.

Uses: worker.jobs.build (axml, manifest, signing, readable), core.findings.
Used by: worker.jobs.build.run.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.build import axml, manifest, readable, signing
from worker.jobs.build.manifest import finding
from worker.jobs.build.readable import Readable

MANIFEST = "AndroidManifest.xml"
MAX_CONFIG_GUESSES = 400
# One copy of a native library is enough to read its strings.
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
UNREAD = (
    "build.debuggable", "build.allow_backup", "build.cleartext", "build.user_certs",
    "build.exported", "build.deep_link", "build.permissions",
)  # fmt: skip


@dataclass
class BuildRead:
    findings: list[FindingIn] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    # check_ids this read couldn't decide (a part it couldn't read): their open issues stay.
    unchecked: list[str] = field(default_factory=list)


def files_of(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def frameworks(names: list[str]) -> list[str]:
    has = set(names)
    out = []
    if any(n.endswith(("index.android.bundle", "main.jsbundle")) for n in has):
        out.append("React Native")
    if (
        any(n.startswith("assets/") and "expo" in n.lower() for n in has)
        or "assets/app.config" in has
    ):
        out.append("Expo")
    if any(n.endswith("/libflutter.so") or n.startswith("assets/flutter_assets/") for n in has):
        out.append("Flutter")
    if "assets/capacitor.config.json" in has or any(n.startswith("assets/public/") for n in has):
        out.append("Capacitor")
    if "assets/www/cordova.js" in has:
        out.append("Cordova")
    return out


def read(root: Path, block_signers: list[str], tree: Readable) -> BuildRead:
    out = BuildRead()
    names = files_of(root)
    out.facts["frameworks"] = frameworks(names)
    res = axml.Resources(root / "resources.arsc" if "resources.arsc" in names else None)
    out.facts["resource_table"] = "read" if res.table is not None else "not read"
    _manifest(root, names, res, tree, out)
    _signing(root, names, block_signers, out)
    _fill(root, names, tree, out)
    return out


def _manifest(
    root: Path, names: list[str], res: axml.Resources, tree: Readable, out: BuildRead
) -> None:
    raw = (root / MANIFEST).read_bytes() if MANIFEST in names else b""
    doc = axml.parse(raw)
    if doc is None:
        out.facts["manifest"] = "not read"
        out.unchecked += UNREAD
        return
    out.facts["manifest"] = "read"
    text = axml.as_text(raw)
    if text:
        readable.add_content(tree, text, MANIFEST)
    got = manifest.read(doc, res)
    out.findings += got.findings
    out.facts |= got.facts
    config = _net_config(root, names, got.net_config)
    if config is None:
        named = doc.find("application") is not None and axml.attr(
            doc.find("application"), "networkSecurityConfig"
        )
        if named:
            out.facts["network_security_config"] = "not found"
            out.unchecked.append("build.user_certs")
        return
    place, config_raw = config
    out.facts["network_security_config"] = place
    out.findings += manifest.read_net_config(axml.parse(config_raw), place)
    config_text = axml.as_text(config_raw)
    if config_text:
        readable.add_content(tree, config_text, place)


def _net_config(root: Path, names: list[str], named: str | None) -> tuple[str, bytes] | None:
    """The network security config: the file the manifest's reference leads to, or (when the
    reference can't be followed) the compiled XML under res/ whose root says it is one."""
    if named and named in names:
        return named, (root / named).read_bytes()
    guesses = [n for n in names if n.startswith("res/") and n.endswith(".xml")]
    for name in guesses[:MAX_CONFIG_GUESSES]:
        path = root / name
        if path.stat().st_size > 64 * 1024:
            continue
        raw = path.read_bytes()
        doc = axml.parse(raw)
        if doc is not None and doc.tag == "network-security-config":
            return name, raw
    return None


def _signing(root: Path, names: list[str], block_signers: list[str], out: BuildRead) -> None:
    jar = [
        root / n
        for n in names
        if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
    ]
    signers = [*block_signers, *signing.from_meta_inf(jar)]
    out.facts["signed"] = bool(signers)
    if not signers:
        out.unchecked.append("build.debug_cert")
        return
    if signing.is_debug(signers):
        out.findings.append(
            finding(
                "build.debug_cert",
                Severity.medium,
                "This build is signed with Android's debug certificate",
                "#signing",
                'The signing certificate is "CN=Android Debug", the one every Android Studio '
                "creates with a known password. It looks like a debug build.",
                "Sign the release build with your own upload or release key. The stores refuse "
                "a debug-signed build.",
                subject="CN=Android Debug",
            )
        )
    else:
        out.findings.append(
            FindingIn(
                check_id="build.debug_cert",
                category=Category.code,
                severity=Severity.ok,
                title="Not signed with the debug certificate",
                location="build/#signing",
            )
        )


def _fill(root: Path, names: list[str], tree: Readable, out: BuildRead) -> None:
    """Put what can be read as text into the readable tree."""
    bundles: list[str] = []
    abi = next((a for a in ABIS if f"lib/{a}/libapp.so" in names), None)
    for name in names:
        path = root / name
        lower = name.lower()
        base = name.rsplit("/", 1)[-1]
        compiled = (
            name == "resources.arsc"
            or (lower.startswith("classes") and lower.endswith(".dex"))
            or (abi is not None and name == f"lib/{abi}/libapp.so")
        )
        in_text_place = lower.startswith(("assets/", "res/raw/")) or "/" not in name
        if name == MANIFEST or lower.startswith("meta-inf/"):
            continue
        if compiled:
            readable.add_strings(tree, path, name)
        elif Path(lower).suffix in readable.BUNDLE_EXT:
            bundles.append(readable.add_bundle(tree, path, name))
        elif in_text_place and readable.is_text_name(base):
            readable.add_text(tree, path, name)
    if bundles:
        out.facts["js_bundle"] = "Hermes bytecode" if "hermes" in bundles else "plain JavaScript"
