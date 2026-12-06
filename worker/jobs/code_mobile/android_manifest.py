"""What a native Android project's AndroidManifest.xml says, read from the repo as text, the way
the build check reads it from an uploaded APK (worker.jobs.build.manifest; same wording and
severity): app data that can be backed up off the phone (android:allowBackup="true") and parts
of the app any other app can reach (an activity, service, receiver or provider that is exported
and guarded by no permission: android:exported="true", or an intent filter with no
android:exported where the target level is below 31, which is when Android stopped guessing).
The launcher activity, a home screen widget's receiver, a media service for the system's
player controls, a media button receiver, a Wear OS listener and a library's own class are meant
to be open, and a receiver for broadcasts only the system may send can't be reached: all left
out. Plain http
and debuggable are read by transport.py. Manifests of debug and test source sets are skipped.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_rules.model.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules.model import Place

BACKUP = "allow_backup"
EXPORTED = "exported"
EXPLICIT_FROM = 31  # from this target level a part with an intent filter must say exported
MAX_LISTED = 20
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_APPLICATION = re.compile(r"<application\b([^>]*)>", re.S)
_PART = re.compile(r"<(activity-alias|activity|service|receiver|provider)\b([^>]*?)(/?)>", re.S)
_TARGET = re.compile(r"""(?:android:targetSdkVersion|targetSdk(?:Version)?)\s*[=( ]\s*["']?(\d+)""")
_GUARDS = ("permission", "readPermission", "writePermission")
_LAUNCHER = re.compile(r"android\.intent\.category\.(?:LAUNCHER|LEANBACK_LAUNCHER)")
_MEDIA_SERVICE = re.compile(
    r"android\.media\.browse\.MediaBrowserService|androidx\.media3\.session\.Media\w+Service"
)
_LIBRARY_CLASSES = ("androidx.", "com.google.android.gms.", "com.google.firebase.")
# Broadcasts only the system may send (Android marks them protected): a receiver that listens
# to nothing else can't be reached by another app.
_SYSTEM_ONLY = re.compile(
    r"android\.intent\.action\.(?:BOOT_COMPLETED|LOCKED_BOOT_COMPLETED|MY_PACKAGE_REPLACED"
    r"|PACKAGE_\w+|ACTION_POWER_(?:CONNECTED|DISCONNECTED)|BATTERY_\w+|TIMEZONE_CHANGED|TIME_SET"
    r"|DATE_CHANGED|LOCALE_CHANGED|SCREEN_ON|SCREEN_OFF|USER_PRESENT|AIRPLANE_MODE"
    r"|DEVICE_STORAGE_\w+|REBOOT|ACTION_SHUTDOWN|QUICKBOOT_POWERON)"
    r"|android\.net\.conn\.CONNECTIVITY_CHANGE|android\.net\.wifi\.\w+"
)
_ACTION = re.compile(r"""<action\b[^>]*?android:name\s*=\s*["']([^"']+)["']""")
# Meant to be open: the headset's media buttons, and Wear OS messages that Google Play services
# hands to the app (its listener checks the caller).
_MEDIA_BUTTON = "android.intent.action.MEDIA_BUTTON"
_WEAR = re.compile(r"com\.google\.android\.gms\.wearable\.\w+")


def _system_only(body: str) -> bool:
    actions = _ACTION.findall(body)
    return bool(actions) and all(_SYSTEM_ONLY.fullmatch(a) for a in actions)


_SKIP_DIR = re.compile(r"/(?:debug|androidTest|test|dev)/")


def _attr(attrs: str, name: str) -> str | None:
    m = re.search(rf"""\bandroid:{name}\s*=\s*(["'])(.*?)\1""", attrs, re.S)
    return m.group(2).strip() if m else None


def _blank(m: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


def _target_level(repo: files.Repo, proj: Project, rel: str, text: str) -> int | None:
    """The app's target level: from the manifest, or from the build file of its module."""
    found = [int(n) for n in _TARGET.findall(text)]
    slashed = "/" + rel
    module = (
        slashed.split("/src/main/")[0] if "/src/main/" in slashed else slashed.rpartition("/")[0]
    ).strip("/")
    for name in ("build.gradle", "build.gradle.kts"):
        path = f"{module}/{name}" if module else name
        if not found and path in repo.paths and proj.owns(path):
            found = [int(n) for n in _TARGET.findall(repo.read(path) or "")]
    return max(found) if found else None


def _backup(rel: str, text: str) -> list[Place]:
    app = _APPLICATION.search(text)
    if app is None or (_attr(app.group(1), "allowBackup") or "").lower() != "true":
        return []
    rules = any(_attr(app.group(1), a) for a in ("dataExtractionRules", "fullBackupContent"))
    what = 'AndroidManifest.xml sets android:allowBackup="true"' + (
        " (backup rules are named; check that they leave tokens and private files out)"
        if rules
        else ""
    )
    line = files.line_of(text, app.start() + app.group(0).find("android:allowBackup"))
    return [Place(BACKUP, rel, line, what, Severity.info)]


def _exported(rel: str, text: str, target: int | None) -> list[Place]:
    app = _APPLICATION.search(text)
    shared = bool(app and _attr(app.group(1), "permission"))
    out: list[Place] = []
    for m in _PART.finditer(text):
        tag, attrs = m.group(1), m.group(2)
        body = ""
        if not m.group(3):
            end = text.find(f"</{tag}>", m.end())
            body = text[m.end() : end if end > 0 else m.end()]
        name = _attr(attrs, "name") or ""
        stated = (_attr(attrs, "exported") or "").lower()
        filtered = "<intent-filter" in body
        if stated not in ("", "true", "false") or not name:
            continue  # set through a reference we can't follow
        implied = not stated and filtered and tag != "provider"
        if implied and (target is None or target >= EXPLICIT_FROM):
            continue  # the build tools refuse this at newer target levels
        guarded = shared or any(_attr(attrs, a) for a in _GUARDS)
        launcher = "android.intent.action.MAIN" in body and bool(_LAUNCHER.search(body))
        # Meant to be open as well: a home screen widget's receiver (the launcher updates it),
        # a media service the system's player controls connect to, and a part that is a
        # library's own class, set up the way its documentation says.
        launcher = (
            launcher
            or (tag == "receiver" and "android.appwidget.provider" in body)
            or (tag == "service" and bool(_MEDIA_SERVICE.search(body)))
            or name.startswith(_LIBRARY_CLASSES)
            # Only the system can send what it listens to, or the headset's media buttons.
            or (
                tag == "receiver"
                and (_system_only(body) or _ACTION.findall(body) == [_MEDIA_BUTTON])
            )
            or (tag == "service" and bool(_WEAR.search(body)))
        )
        if not (stated == "true" or implied) or guarded or launcher:
            continue
        kind = {"activity-alias": "activity"}.get(tag, tag)
        short = name.rsplit(".", 1)[-1]
        how = (
            'with android:exported="true"'
            if stated
            else f"through its intent filter (no android:exported, target level {target})"
        )
        what = f"the {kind} {short} is exported {how} and no permission guards it"
        severity = Severity.info if kind == "activity" else Severity.medium
        out.append(Place(EXPORTED, rel, files.line_of(text, m.start()), what, severity))
    return out[:MAX_LISTED]


def check(repo: files.Repo, proj: Project) -> list[Place]:
    if not proj.android:
        return []
    out: list[Place] = []
    for rel in repo.paths:
        if files.base(rel) != "AndroidManifest.xml" or not proj.owns(rel):
            continue
        if files.is_test(rel) or _SKIP_DIR.search(f"/{rel}"):
            continue
        raw = repo.read(rel)
        if not raw:
            continue
        text = _COMMENT.sub(_blank, raw)
        out += _backup(rel, text)
        out += _exported(rel, text, _target_level(repo, proj, rel, text))
    return list(dict.fromkeys(out))
