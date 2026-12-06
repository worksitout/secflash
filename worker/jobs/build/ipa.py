"""Reads an unpacked iOS build (IPA): Info.plist (App Transport Security exceptions, URL
schemes, the reasons shown for permissions), embedded.mobileprovision (a development profile,
get-task-allow), and fills the readable tree with the plists as JSON text (GoogleService-Info.plist
among them), the JavaScript bundle of React Native or Expo, the strings of Flutter's
App.framework/App and of the app's own binary, and the web assets of Capacitor and Cordova.
Plists are read with plistlib; nothing is run. Of the provisioning profile only two facts are
kept: names, team and device ids in it are never stored.

Uses: plistlib, worker.jobs.build (readable, manifest.finding, apk.BuildRead), core.findings.
Used by: worker.jobs.build.run.
"""

import json
import plistlib
import re
from pathlib import Path
from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.build import readable
from worker.jobs.build.apk import BuildRead, files_of
from worker.jobs.build.manifest import LOCAL_HOSTS, MAX_LISTED, finding
from worker.jobs.build.readable import Readable

MAX_PLIST_BYTES = 4 * 1024 * 1024
PROFILE = "embedded.mobileprovision"
UNREAD = ("build.ios.ats", "build.ios.url_scheme", "build.ios.usage")
_APP = re.compile(r"^Payload/[^/]+\.app/")
_USAGE = re.compile(r"^NS\w+UsageDescription$")
_PLIST_BODY = re.compile(rb"<\?xml.*?</plist>", re.S)
WEB_DIRS = ("public/", "www/")


def load_plist(raw: bytes) -> dict[str, Any] | None:
    """A plist (XML or binary) as a dict; None when it can't be read."""
    if not raw or len(raw) > MAX_PLIST_BYTES:
        return None
    try:
        data = plistlib.loads(raw)
    except Exception:  # noqa: BLE001 (plistlib raises many things on a damaged file)
        return None
    return data if isinstance(data, dict) else None


def profile_plist(raw: bytes) -> dict[str, Any] | None:
    """The plist inside a provisioning profile: it sits as plain XML in a signed wrapper."""
    body = _PLIST_BODY.search(raw[:MAX_PLIST_BYTES])
    return load_plist(body.group()) if body else None


def _ok(check_id: str, title: str, place: str) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=Severity.ok,
        title=title,
        location=f"build/{place}",
    )


def read(root: Path, tree: Readable) -> BuildRead:
    out = BuildRead()
    names = files_of(root)
    prefix = next((m.group() for n in names if (m := _APP.match(n))), None)
    if prefix is None:
        out.facts["info_plist"] = "not read"
        out.unchecked += [*UNREAD, "build.ios.dev_profile"]
        return out
    inside = [n[len(prefix) :] for n in names if n.startswith(prefix)]
    app = root / prefix
    info = load_plist((app / "Info.plist").read_bytes()) if "Info.plist" in inside else None
    if info is None:
        out.facts["info_plist"] = "not read"
        out.unchecked += UNREAD
    else:
        out.facts |= {
            "info_plist": "read",
            "bundle_id": _text(info.get("CFBundleIdentifier")),
            "version": _text(info.get("CFBundleShortVersionString")),
            "min_os": _text(info.get("MinimumOSVersion")),
        }
        place = prefix + "Info.plist"
        out.findings += [*_ats(info, place), *_schemes(info, place), *_usage(info, place)]
    _profile(app, inside, prefix, out)
    out.facts["frameworks"] = _frameworks(inside)
    _fill(app, inside, prefix, _text((info or {}).get("CFBundleExecutable")), tree, out)
    return out


def _as_json(data: dict[str, Any] | None) -> str | None:
    """A plist as JSON text for the readable tree: one "name": "value" per line, the shape the
    key rules and the text readers know. None when it can't be written."""
    if data is None:
        return None
    try:
        return json.dumps(data, indent=1, default=str, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return None


def _text(value: Any) -> str | None:
    return value[:200] if isinstance(value, str) else None


def _ats(info: dict[str, Any], place: str) -> list[FindingIn]:
    ats = info.get("NSAppTransportSecurity")
    ats = ats if isinstance(ats, dict) else {}
    domains_raw = ats.get("NSExceptionDomains")
    domains = sorted(
        str(name)
        for name, rule in (domains_raw.items() if isinstance(domains_raw, dict) else [])
        if isinstance(rule, dict) and rule.get("NSExceptionAllowsInsecureHTTPLoads") is True
    )
    if ats.get("NSAllowsArbitraryLoads") is True:
        return [
            finding(
                "build.ios.ats",
                Severity.medium,
                "This build allows plain http everywhere",
                f"{place}#NSAppTransportSecurity",
                "Info.plist sets NSAllowsArbitraryLoads to true, which turns App Transport "
                "Security off for every address.",
                "Remove NSAllowsArbitraryLoads and use https. If one host really needs http, "
                "name only that host under NSExceptionDomains. App Store review asks for a "
                "reason.",
                setting="NSAllowsArbitraryLoads = true",
            )
        ]
    if domains:
        local_only = all(d in LOCAL_HOSTS for d in domains)
        return [
            finding(
                "build.ios.ats",
                Severity.info if local_only else Severity.medium,
                f"This build allows plain http for {len(domains)} "
                + ("address" if len(domains) == 1 else "addresses")
                + (" (local only)" if local_only else ""),
                f"{place}#NSExceptionDomains",
                f"Info.plist allows insecure http loads for: {', '.join(domains[:10])}.",
                "Use https for these hosts and remove the exception; keep local ones in a "
                "debug-only configuration.",
                domains=domains[:MAX_LISTED],
            )
        ]
    return [_ok("build.ios.ats", "App Transport Security is not weakened", place)]


def _schemes(info: dict[str, Any], place: str) -> list[FindingIn]:
    types = info.get("CFBundleURLTypes")
    schemes = sorted(
        {
            str(s)
            for t in (types if isinstance(types, list) else [])
            if isinstance(t, dict)
            for s in (t.get("CFBundleURLSchemes") or [])
            if isinstance(s, str)
        }
    )
    if not schemes:
        return []
    return [
        finding(
            "build.ios.url_scheme",
            Severity.info,
            "Another app can claim this app's link scheme",
            f"{place}#CFBundleURLTypes",
            "Info.plist registers its own link scheme: "
            f"{', '.join(s + '://' for s in schemes[:8])}. "
            "iOS doesn't keep a scheme for one app.",
            "Use universal links (https, with the associated domains file on your site) for "
            "anything that carries a login code or token, and treat what a link carries as "
            "untrusted input.",
            schemes=schemes[:MAX_LISTED],
        )
    ]


def _usage(info: dict[str, Any], place: str) -> list[FindingIn]:
    keys = sorted(k for k in info if isinstance(k, str) and _USAGE.match(k))
    weak = [k for k in keys if not isinstance(info[k], str) or len(info[k].strip()) < 10]
    if not weak:
        return [_ok("build.ios.usage", "Every permission has a reason text", place)] if keys else []
    return [
        finding(
            "build.ios.usage",
            Severity.info,
            f"{len(weak)} permission {'reason is' if len(weak) == 1 else 'reasons are'} "
            "empty or very short",
            f"{place}#usage-descriptions",
            f"These reasons shown to the user are empty or under 10 characters: "
            f"{', '.join(weak[:8])}. App Store review rejects a reason that doesn't say what "
            "the data is used for.",
            "Write one plain sentence per permission that says what the app does with it.",
            keys=weak[:MAX_LISTED],
        )
    ]


def _profile(app: Path, inside: list[str], prefix: str, out: BuildRead) -> None:
    if PROFILE not in inside:
        out.facts["provisioning_profile"] = "none (as a build from the App Store has)"
        return
    path = app / PROFILE
    data = profile_plist(path.read_bytes()) if path.stat().st_size <= MAX_PLIST_BYTES else None
    if data is None:
        out.facts["provisioning_profile"] = "not read"
        out.unchecked.append("build.ios.dev_profile")
        return
    rights = data.get("Entitlements")
    debug = isinstance(rights, dict) and rights.get("get-task-allow") is True
    devices = data.get("ProvisionedDevices")
    kind = (
        "development"
        if debug
        else "ad hoc"
        if isinstance(devices, list)
        else "enterprise"
        if data.get("ProvisionsAllDevices") is True
        else "distribution"
    )
    out.facts["provisioning_profile"] = kind
    place = prefix + PROFILE
    if debug:
        out.findings.append(
            finding(
                "build.ios.dev_profile",
                Severity.medium,
                "This build was made with a development profile",
                f"{place}#get-task-allow",
                "Its provisioning profile sets get-task-allow, so a debugger can attach to the "
                "app. It looks like a development build.",
                "Archive the app with a distribution profile (App Store or ad hoc) before you "
                "hand it out.",
                profile=kind,
            )
        )
    else:
        out.findings.append(
            _ok("build.ios.dev_profile", "Not made with a development profile", place)
        )


def _frameworks(inside: list[str]) -> list[str]:
    has = set(inside)
    out = []
    if "main.jsbundle" in has:
        out.append("React Native")
    if any(n.startswith("Frameworks/Expo") or n.startswith("EXConstants.bundle/") for n in has):
        out.append("Expo")
    if "Frameworks/App.framework/App" in has or "Frameworks/Flutter.framework/Flutter" in has:
        out.append("Flutter")
    if "capacitor.config.json" in has or "public/index.html" in has:
        out.append("Capacitor")
    if "www/cordova.js" in has:
        out.append("Cordova")
    return out


def _fill(
    app: Path, inside: list[str], prefix: str, binary: str | None, tree: Readable, out: BuildRead
) -> None:
    bundles: list[str] = []
    for name in inside:
        path = app / name
        lower = name.lower()
        rel = prefix + name
        top = "/" not in name
        if lower.endswith(".plist") and (top or name.startswith(WEB_DIRS)):
            data = load_plist(path.read_bytes()) if path.stat().st_size <= MAX_PLIST_BYTES else None
            text = _as_json(data)
            if text is not None:
                readable.add_content(tree, text, rel, as_name=rel + ".json")
        elif Path(lower).suffix in readable.BUNDLE_EXT and top:
            bundles.append(readable.add_bundle(tree, path, rel))
        elif name == "Frameworks/App.framework/App" or (binary and name == binary):
            readable.add_strings(tree, path, rel)
        elif (top or name.startswith(WEB_DIRS)) and readable.is_text_name(name.rsplit("/", 1)[-1]):
            readable.add_text(tree, path, rel)
    if bundles:
        out.facts["js_bundle"] = "Hermes bytecode" if "hermes" in bundles else "plain JavaScript"
