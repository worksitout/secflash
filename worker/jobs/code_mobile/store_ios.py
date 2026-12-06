"""Store rules about the iOS side, read as text. Purpose strings (Apple guideline 5.1.1(ii)): the
app uses a camera, photos, location, microphone, contacts or Face ID package and no matching
NS...UsageDescription is in Info.plist, the Xcode build settings or the Expo config (a plugin
for that package counts as providing it), or it is a placeholder. Privacy manifest: a checked-in
iOS project with no PrivacyInfo.xcprivacy (an Expo app with no ios folder can't be judged and is
skipped). App Tracking Transparency (guideline 5.1.2(i)): an ads or attribution library with no
tracking prompt. All guesses worded "it looks like". Info only.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_rules.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place

PERMISSION = "permission_strings"
MANIFEST = "privacy_manifest"
TRACKING = "tracking_prompt"
# (what, plist keys any of which will do, packages that use it, code that uses it)
USES: list[tuple[str, tuple[str, ...], frozenset[str], str]] = [
    ("the camera", ("NSCameraUsageDescription",),
     frozenset({"expo-camera", "expo-barcode-scanner", "react-native-vision-camera",
                "react-native-camera", "camera", "mobile_scanner", "qr_code_scanner",
                "@capacitor/camera", "react-native-qrcode-scanner"}),
     r"launchCameraAsync|ImageSource\.camera|\blaunchCamera\("),
    ("the photo library", ("NSPhotoLibraryUsageDescription",),
     frozenset({"expo-media-library", "react-native-image-crop-picker", "photo_manager",
                "@react-native-camera-roll/camera-roll", "@react-native-community/cameraroll"}),
     ""),
    ("the microphone", ("NSMicrophoneUsageDescription",),
     frozenset({"react-native-audio-recorder-player", "record", "flutter_sound",
                "@react-native-voice/voice", "react-native-live-audio-stream"}),
     r"requestRecordingPermissionsAsync|Audio\.Recording|useAudioRecorder"),
    ("the location", ("NSLocationWhenInUseUsageDescription",
                      "NSLocationAlwaysAndWhenInUseUsageDescription",
                      "NSLocationAlwaysUsageDescription"),
     frozenset({"expo-location", "react-native-geolocation-service",
                "@react-native-community/geolocation", "geolocator", "location",
                "@capacitor/geolocation", "react-native-background-geolocation"}),
     ""),
    ("the contacts", ("NSContactsUsageDescription",),
     frozenset({"expo-contacts", "react-native-contacts", "contacts_service", "flutter_contacts",
                "@capacitor-community/contacts"}),
     ""),
    ("Face ID", ("NSFaceIDUsageDescription",),
     frozenset({"expo-local-authentication", "local_auth", "react-native-biometrics",
                "react-native-touch-id"}),
     ""),
]  # fmt: skip
TRACKERS = frozenset(
    {
        "react-native-fbsdk-next", "react-native-google-mobile-ads", "expo-ads-admob",
        "react-native-appsflyer", "react-native-adjust", "react-native-branch",
        "react-native-applovin-max", "react-native-unity-ads", "@capacitor-community/admob",
        "facebook_app_events", "google_mobile_ads", "appsflyer_sdk", "adjust_sdk",
        "flutter_branch_sdk", "applovin_max", "unity_ads_plugin",
    }
)  # fmt: skip
ATT_DEPS = frozenset(
    {
        "expo-tracking-transparency",
        "react-native-tracking-transparency",
        "app_tracking_transparency",
    }
)
_ATT_TEXT = re.compile(
    r"requestTrackingPermission|requestTrackingAuthorization|ATTrackingManager|"
    r"NSUserTrackingUsageDescription|userTrackingPermission"
)
_PLACEHOLDER = re.compile(
    r"(?i)^\s*(?:|todo|tbd|fixme|placeholder|lorem.*|test|asdf+|xxx+|description|"
    r"usage description|your .* here|string|permission|\$\(.*\))\s*$"
)


def placeholder(value: str) -> bool:
    words = re.findall(r"[A-Za-z]+", value)
    return bool(_PLACEHOLDER.match(value)) or (len(words) < 3 and len(value.strip()) < 12)


def _plist_value(text: str, key: str) -> str | None:
    """The string set for a key in an Info.plist, "" for an empty one, None if the key is absent."""
    m = re.search(rf"<key>{key}</key>\s*(?:<string>(.*?)</string>|<string\s*/>)", text, re.S)
    return None if m is None else (m.group(1) or "")


class Plists:
    """Where the project can set a purpose string: Info.plist files, Xcode build settings and the
    Expo config. None of it is known for a project with none of those (nothing to judge)."""

    def __init__(self, repo: files.Repo, proj: Project) -> None:
        owned = [r for r in repo.paths if proj.owns(r)]
        self.plists = [t for r in owned if files.base(r) == "Info.plist" and (t := repo.read(r))]
        self.pbx = " ".join(
            t for r in owned if r.endswith("project.pbxproj") and (t := repo.read(r))
        )
        cfg = [r for r in owned if re.fullmatch(r"app\.(?:json|config\.\w+)", files.base(r))]
        self.config = " ".join(repo.read(r) or "" for r in cfg)
        self.known = bool(self.plists or self.pbx or self.config)

    def provided(self, keys: tuple[str, ...], deps: frozenset[str], used: set[str]) -> bool | None:
        """True if a good string or a plugin covers it, False if absent or a placeholder."""
        found = False
        for key in keys:
            for text in self.plists:
                v = _plist_value(text, key)
                if v is not None:
                    found = True
                    if not placeholder(v):
                        return True
            if f"INFOPLIST_KEY_{key}" in self.pbx:
                return True
            m = re.search(rf"""['"]?{key}['"]?\s*:\s*['"]([^'"]*)['"]""", self.config)
            if m:
                found = True
                if not placeholder(m.group(1)):
                    return True
            elif key in self.config:
                return True  # set from a variable: can't read it, leave it alone
        if used and any(f"'{d}'" in self.config or f'"{d}"' in self.config for d in used):
            return True  # a config plugin for the package sets a default text
        return False if found or self.known else None


def permissions(repo: files.Repo, proj: Project, sources: list[tuple[str, str]]) -> list[Place]:
    if not proj.ios:
        return []
    plists, out = Plists(repo, proj), []
    for what, keys, packages, code in USES:
        used = set(proj.deps) & packages
        rel, line = proj.anchor, 0
        for r, c in sources if code else []:
            if m := re.search(code, c):
                rel, line = r, files.line_of(c, m.start())
                break
        if not (used or line):
            continue
        state = plists.provided(keys, proj.deps, used)
        if state is False:
            via = f" ({sorted(used)[0]})" if used else ""
            out.append(
                Place(
                    PERMISSION,
                    rel,
                    line,
                    f"{what}{via} is used and {keys[0]} is missing or a placeholder",
                    Severity.info,
                )
            )
    return out


def privacy_manifest(repo: files.Repo, proj: Project) -> list[Place]:
    owned = [r for r in repo.paths if proj.owns(r)]
    if not proj.ios or not any(".xcodeproj/" in r for r in owned):
        return []
    if any(r.endswith("PrivacyInfo.xcprivacy") for r in owned):
        return []
    if any(
        "privacyManifests" in (repo.read(r) or "")
        for r in owned
        if files.base(r).startswith("app.")
    ):
        return []
    return [
        Place(
            MANIFEST,
            proj.anchor,
            0,
            f"the iOS project of the {proj.label} app has no PrivacyInfo.xcprivacy",
            Severity.info,
        )
    ]


def tracking(repo: files.Repo, proj: Project, sources: list[tuple[str, str]]) -> list[Place]:
    found = sorted(set(proj.deps) & TRACKERS)
    if not proj.ios or not found or set(proj.deps) & ATT_DEPS:
        return []
    texts = [c for _, c in sources] + [t for t in Plists(repo, proj).plists]
    texts.append(Plists(repo, proj).config)
    if any(_ATT_TEXT.search(t) for t in texts):
        return []
    what = f"{found[0]} is installed and no tracking prompt was found"
    return [Place(TRACKING, proj.anchor, 0, what, Severity.info)]


def check(repo: files.Repo, proj: Project) -> list[Place]:
    if proj.framework == "Android":
        return []
    sources = []
    for rel in repo.paths:
        if proj.owns(rel) and rel.endswith(files.SOURCE_EXTS) and not files.is_test(rel):
            text = repo.read(rel)
            if text:
                sources.append((rel, browserkeys.strip_comments(text)))
    return (
        permissions(repo, proj, sources)
        + privacy_manifest(repo, proj)
        + tracking(repo, proj, sources)
    )
