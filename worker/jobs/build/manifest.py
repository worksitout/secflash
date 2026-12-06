"""What an Android build's manifest and network security config say: debuggable, backups, plain
http, trust in user-added certificates, parts open to other apps, deep links, sensitive
permissions. Read from the element trees worker.jobs.build.axml parses; nothing is installed or
run. A setting we can't read (a reference we can't follow) is neither reported nor passed.

Uses: worker.jobs.build.axml (attr, Resources), core.findings. Used by: worker.jobs.build.apk.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.build.axml import Resources, attr

FILE = "AndroidManifest.xml"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
MAX_LISTED = 40
LAUNCHERS = {"android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"}
WEB = {"http", "https"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "10.0.2.2", "10.0.3.2"}
# Permissions that reach private data or powerful features. True: Google Play asks for a
# declaration or a review before an app may use it.
SENSITIVE: dict[str, bool] = {
    "READ_SMS": True,
    "SEND_SMS": True,
    "RECEIVE_SMS": True,
    "READ_CALL_LOG": True,
    "WRITE_CALL_LOG": True,
    "PROCESS_OUTGOING_CALLS": True,
    "ACCESS_BACKGROUND_LOCATION": True,
    "MANAGE_EXTERNAL_STORAGE": True,
    "QUERY_ALL_PACKAGES": True,
    "REQUEST_INSTALL_PACKAGES": True,
    "SYSTEM_ALERT_WINDOW": False,
    "BIND_ACCESSIBILITY_SERVICE": True,
    "READ_CONTACTS": False,
    "WRITE_CONTACTS": False,
    "GET_ACCOUNTS": False,
    "ACCESS_FINE_LOCATION": False,
    "RECORD_AUDIO": False,
    "CAMERA": False,
    "READ_PHONE_STATE": False,
    "READ_PHONE_NUMBERS": False,
    "CALL_PHONE": False,
    "READ_CALENDAR": False,
    "BODY_SENSORS": False,
    "READ_EXTERNAL_STORAGE": False,
    "WRITE_EXTERNAL_STORAGE": False,
    "READ_MEDIA_IMAGES": False,
    "READ_MEDIA_VIDEO": False,
    "USE_FULL_SCREEN_INTENT": True,
}


@dataclass
class ManifestRead:
    findings: list[FindingIn] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    # The network security config's path inside the build, when the manifest names one.
    net_config: str | None = None


def finding(
    check_id: str,
    severity: Severity,
    title: str,
    place: str,
    summary: str,
    fix: str = "",
    **evidence: Any,
) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=severity,
        title=title,
        location=f"build/{place}",
        summary=summary,
        evidence={"file": place.split("#", 1)[0], **evidence},
        fix=fix,
    )


def _flag(el: Any, name: str, res: Resources) -> bool | None:
    """An on/off attribute: True, False, or None when it isn't set or can't be read."""
    value = res.resolve(attr(el, name))
    if value is None:
        return None
    return {"true": True, "false": False}.get(value.strip().lower())


def read(root: Any, res: Resources) -> ManifestRead:
    out = ManifestRead()
    app = root.find("application")
    sdk = root.find("uses-sdk")
    out.facts = {
        "package": root.get("package"),
        "version": attr(root, "versionName"),
        "min_sdk": attr(sdk, "minSdkVersion") if sdk is not None else None,
        "target_sdk": attr(sdk, "targetSdkVersion") if sdk is not None else None,
    }
    _permissions(root, out)
    if app is None:
        return out
    out.net_config = res.resolve(attr(app, "networkSecurityConfig"))
    _debuggable(app, res, out)
    _backup(app, res, out)
    _cleartext(app, res, out)
    _exported(app, res, out)
    _deep_links(app, res, out)
    return out


def _debuggable(app: Any, res: Resources, out: ManifestRead) -> None:
    on = _flag(app, "debuggable", res)
    if attr(app, "debuggable") is not None and on is None:
        return  # set through a reference we couldn't follow: we can't say
    if on:
        out.findings.append(
            finding(
                "build.debuggable",
                Severity.medium,
                "This build can be debugged",
                f"{FILE}#debuggable",
                'The manifest sets android:debuggable="true". It looks like a debug build.',
                "Upload and ship the release build. In Gradle, the release build type must not "
                "set debuggable true.",
                setting='android:debuggable="true"',
            )
        )
    else:
        out.findings.append(_ok("build.debuggable", "The build is not debuggable"))


def _backup(app: Any, res: Resources, out: ManifestRead) -> None:
    on = _flag(app, "allowBackup", res)
    stated = attr(app, "allowBackup") is not None
    if stated and on is None:
        return
    if on is False:
        out.findings.append(_ok("build.allow_backup", "Backups of app data are turned off"))
        return
    saw = (
        'The manifest sets android:allowBackup="true".'
        if stated
        else "The manifest doesn't set android:allowBackup, and Android then allows backups."
    )
    out.findings.append(
        finding(
            "build.allow_backup",
            Severity.info,
            "App data can be backed up off the phone",
            f"{FILE}#allowBackup",
            saw,
            'Set android:allowBackup="false", or name what may be backed up with '
            "android:dataExtractionRules, leaving out tokens and anything private.",
            setting='android:allowBackup="true"' if stated else "android:allowBackup not set",
            rules=attr(app, "dataExtractionRules") is not None
            or attr(app, "fullBackupContent") is not None,
        )
    )


def _cleartext(app: Any, res: Resources, out: ManifestRead) -> None:
    on = _flag(app, "usesCleartextTraffic", res)
    if on:
        note = (
            " A network security config is also set and can narrow this; it is read separately."
            if out.net_config
            else ""
        )
        out.findings.append(
            finding(
                "build.cleartext",
                Severity.medium,
                "This build allows plain http",
                f"{FILE}#usesCleartextTraffic",
                'The manifest sets android:usesCleartextTraffic="true".' + note,
                "Remove the attribute or set it to false, and use https for every address the "
                "app calls.",
                setting='android:usesCleartextTraffic="true"',
            )
        )
    elif attr(app, "usesCleartextTraffic") is None or on is False:
        out.findings.append(_ok("build.cleartext", "The manifest does not allow plain http"))


def _ok(check_id: str, title: str) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=Severity.ok,
        title=title,
        location=f"build/{FILE}",
    )


def _permissions(root: Any, out: ManifestRead) -> None:
    asked = sorted(
        {
            str(attr(el, "name") or "")
            for tag in ("uses-permission", "uses-permission-sdk-23")
            for el in root.iter(tag)
        }
        - {""}
    )
    out.facts["permissions"] = len(asked)
    hits = [p for p in asked if p.rsplit(".", 1)[-1] in SENSITIVE]
    if not hits:
        return
    review = [p.rsplit(".", 1)[-1] for p in hits if SENSITIVE[p.rsplit(".", 1)[-1]]]
    summary = f"The manifest asks for {_count(len(hits), 'sensitive permission')}."
    if review:
        summary += f" Google Play asks for a declaration or a review for: {', '.join(review)}."
    out.findings.append(
        finding(
            "build.permissions",
            Severity.info,
            f"The build asks for {_count(len(hits), 'sensitive permission')}",
            f"{FILE}#permissions",
            summary,
            "Remove each permission the app doesn't need. A library can add one: "
            'tools:node="remove" in your manifest takes it out again.',
            permissions=[p.rsplit(".", 1)[-1] for p in hits],
            play_review=review,
        )
    )


def _filters(el: Any) -> list[tuple[set[str], set[str], list[Any], Any]]:
    """Each intent filter of a component: (actions, categories, data elements, the filter)."""
    out = []
    for f in el.findall("intent-filter"):
        actions = {str(attr(a, "name")) for a in f.findall("action")}
        cats = {str(attr(c, "name")) for c in f.findall("category")}
        out.append((actions, cats, f.findall("data"), f))
    return out


def _exported(app: Any, res: Resources, out: ManifestRead) -> None:
    shared = attr(app, "permission")
    found: list[FindingIn] = []
    for tag in COMPONENTS:
        for el in app.findall(tag):
            name = str(attr(el, "name") or "")
            filters = _filters(el)
            stated = _flag(el, "exported", res)
            if attr(el, "exported") is not None and stated is None:
                continue  # can't read it
            is_open = stated if stated is not None else bool(filters) and tag != "provider"
            guarded = shared or any(
                attr(el, a) for a in ("permission", "readPermission", "writePermission")
            )
            launcher = any(
                "android.intent.action.MAIN" in actions and cats & LAUNCHERS
                for actions, cats, _, _ in filters
            )
            if not is_open or guarded or launcher or not name:
                continue
            screen = tag in ("activity", "activity-alias")
            kind = {"activity-alias": "activity"}.get(tag, tag)
            found.append(
                finding(
                    "build.exported",
                    Severity.info if screen else Severity.medium,
                    f"Any app on the phone can reach this {kind}: {name.rsplit('.', 1)[-1]}",
                    f"{FILE}#{tag}:{name}",
                    f"The {kind} {name} is exported "
                    + (
                        'with android:exported="true"'
                        if stated
                        else "because it has an intent filter and no android:exported"
                    )
                    + ", and no permission guards it.",
                    'Set android:exported="false" if only your own app uses it. If other apps '
                    "must reach it, guard it with android:permission and check what it is sent.",
                    component=name,
                    kind=kind,
                )
            )
    out.facts["exported_open"] = len(found)
    out.findings += found[:MAX_LISTED]
    if not found:
        out.findings.append(
            _ok("build.exported", "No part of the app is open to other apps without a permission")
        )


def _deep_links(app: Any, res: Resources, out: ManifestRead) -> None:
    custom: set[str] = set()
    unverified: set[str] = set()
    for tag in ("activity", "activity-alias"):
        for el in app.findall(tag):
            for actions, cats, data, f in _filters(el):
                if "android.intent.action.VIEW" not in actions:
                    continue
                if "android.intent.category.BROWSABLE" not in cats:
                    continue
                schemes = {res.resolve(attr(d, "scheme")) for d in data} - {None}
                hosts = {res.resolve(attr(d, "host")) for d in data} - {None}
                web = {s for s in schemes if s and s.lower() in WEB}
                custom |= {f"{s}://" for s in schemes if s and s.lower() not in WEB}
                if web and _flag(f, "autoVerify", res) is not True:
                    unverified |= {str(h) for h in hosts}
    if not custom and not unverified:
        return
    saw = []
    if custom:
        saw.append(f"its own link scheme ({', '.join(sorted(custom)[:8])})")
    if unverified:
        saw.append(f"web links without android:autoVerify ({', '.join(sorted(unverified)[:8])})")
    out.findings.append(
        finding(
            "build.deep_link",
            Severity.info,
            "Another app can claim this app's links",
            f"{FILE}#deep-links",
            f"The manifest opens the app from {' and from '.join(saw)}.",
            'For web links, set android:autoVerify="true" and publish assetlinks.json on the '
            "site. Never send a login code or token through a link with your own scheme, and "
            "treat everything a link carries as untrusted input.",
            schemes=sorted(custom)[:MAX_LISTED],
            hosts=sorted(unverified)[:MAX_LISTED],
        )
    )


def _count(n: int, one: str) -> str:
    return f"{n} {one}" + ("" if n == 1 else "s")


# --- network security config ------------------------------------------------------------------


def read_net_config(root: Any, place: str) -> list[FindingIn]:
    """A parsed network security config: plain http allowed, user-added certificates trusted.
    <debug-overrides> only applies to debuggable builds and is left alone."""
    out: list[FindingIn] = []
    if root is None or root.tag != "network-security-config":
        return out
    base = root.find("base-config")
    on: Callable[[Any], bool] = lambda el: (  # noqa: E731
        el is not None and str(el.get("cleartextTrafficPermitted", "")).lower() == "true"
    )
    domains = sorted(
        {
            (d.text or "").strip()
            for cfg in root.iter("domain-config")
            if on(cfg)
            for d in cfg.findall("domain")
        }
        - {""}
    )
    real = [d for d in domains if d not in LOCAL_HOSTS]
    if on(base):
        out.append(
            finding(
                "build.cleartext",
                Severity.medium,
                "The network security config allows plain http everywhere",
                f"{place}#base-config",
                'Its base-config sets cleartextTrafficPermitted="true".',
                "Set it to false and use https for every address the app calls.",
                setting='base-config cleartextTrafficPermitted="true"',
            )
        )
    elif domains:
        local_only = not real
        out.append(
            finding(
                "build.cleartext",
                Severity.info if local_only else Severity.medium,
                "The network security config allows plain http for "
                + _count(len(domains), "address")
                + (" (local only)" if local_only else ""),
                f"{place}#domain-config",
                f"Plain http is allowed for: {', '.join(domains[:10])}."
                + (" These are addresses of your own computer or emulator." if local_only else ""),
                "Keep such exceptions in a debug-only config (src/debug), and use https for "
                "real hosts.",
                domains=domains[:MAX_LISTED],
            )
        )
    user = [
        cfg.tag
        for cfg in [*root.iter("base-config"), *root.iter("domain-config")]
        for c in cfg.iter("certificates")
        if str(c.get("src", "")).lower() == "user"
    ]
    if user:
        out.append(
            finding(
                "build.user_certs",
                Severity.medium,
                "This build trusts certificates the phone's user adds",
                f"{place}#trust-anchors",
                'The network security config lists <certificates src="user"/> outside '
                "debug-overrides, so a certificate added on the phone can read the app's https "
                "traffic.",
                'Move src="user" into <debug-overrides>, so only debug builds trust it.',
                where=sorted(set(user)),
            )
        )
    return out
