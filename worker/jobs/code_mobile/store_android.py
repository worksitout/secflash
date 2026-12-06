"""Store rule about Android: a targetSdkVersion below the level Google Play asks of new apps and app
updates. Read as a plain number from build.gradle(.kts), the manifest, gradle.properties or the
Expo config (expo-build-properties); a value taken from a variable (flutter.targetSdkVersion,
rootProject.ext) is not guessed at. Wear OS, TV and Automotive apps have other minimums and are
skipped. Info only, worded "it looks like": an extension, a private app or a store other than
Google Play makes it a false alarm.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_rules.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place

KIND = "target_sdk"
# The level Google Play asks of new apps and app updates (Android 16). Phone and tablet apps;
# Wear OS needs 35, TV and XR 34. It moves each year around 31 August: before relying on a
# change, check https://developer.android.com/google/play/requirements/target-sdk
# Last checked 2026-11-11: "Starting August 31 2026 ... must target Android 16 (API level 36)".
MIN_TARGET_SDK = 36
_TARGET = re.compile(
    r"""(?:targetSdk(?:Version)?|android:targetSdkVersion)['"]?\s*(?:=|:)?\s*['"]?(\d{2})\b"""
)
_OTHER_DEVICE = re.compile(
    r"android\.hardware\.type\.(?:watch|automotive|television)|android\.software\.leanback|"
    r"LEANBACK_LAUNCHER"
)
_NAMES = ("build.gradle", "build.gradle.kts", "AndroidManifest.xml", "gradle.properties")


def check(repo: files.Repo, proj: Project) -> list[Place]:
    if not proj.android:
        return []
    owned = [r for r in repo.paths if proj.owns(r) and not files.is_test(r)]
    for r in owned:
        if files.base(r) == "AndroidManifest.xml" and _OTHER_DEVICE.search(repo.read(r) or ""):
            return []
    out = []
    for rel in owned:
        name = files.base(rel)
        expo = proj.framework == "Expo" and re.fullmatch(r"app\.(?:json|config\.\w+)", name)
        if name not in _NAMES and not expo:
            continue
        text = repo.read(rel)
        if not text:
            continue
        clean = browserkeys.strip_comments(text) if name != "gradle.properties" else text
        values = [(int(m.group(1)), m.start()) for m in _TARGET.finditer(clean)]
        low = [(v, o) for v, o in values if v < MIN_TARGET_SDK]
        if low and not any(v >= MIN_TARGET_SDK for v, _ in values):
            v, offset = min(low)
            what = f"{name} targets Android API level {v}; Google Play asks for {MIN_TARGET_SDK}"
            out.append(Place(KIND, rel, files.line_of(clean, offset), what, Severity.info))
    return out
