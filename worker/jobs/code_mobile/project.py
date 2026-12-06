"""Which folders of the repo are a mobile app, and with which framework: Expo, React Native,
Flutter, Capacitor or Ionic (read from package.json and pubspec.yaml), and native iOS (an
.xcodeproj, or a Podfile for iOS) or Android (a src/main/AndroidManifest.xml) that no framework
folder already holds. A Swift package (Package.swift) alone is a library or a server, not an app.
A monorepo can hold the app in a subfolder; markers are looked for up to four folders down (an
Android manifest sits three folders inside its project, so it may be that much deeper). A plain
web repo has none, and then no mobile rule runs. Text only.
Uses: json, re, worker.jobs.code_mobile.files. Used by: worker.jobs.code_mobile and its rules.
"""

import json
import re
from dataclasses import dataclass, field

from worker.jobs.code_mobile import files

MAX_DEPTH = 4
ANDROID_MANIFEST = "src/main/AndroidManifest.xml"
FLUTTER = re.compile(r"(?m)^\s+flutter:\s*\n\s+sdk:\s*flutter\b")
PODFILE_IOS = re.compile(r"(?m)^\s*platform\s+:ios\b")
_DEP_SECTION = re.compile(r"(?m)^(dependencies|dev_dependencies):\s*$")
_DEP_LINE = re.compile(r"^  ([A-Za-z0-9_]+):")


@dataclass
class Project:
    root: str  # "" for the repo root
    framework: str  # "Expo", "React Native", "Flutter", "Capacitor", "Ionic", "iOS", "Android"
    anchor: str  # the marker file the finding points at
    deps: frozenset[str] = field(default_factory=frozenset)  # npm or pub package names
    ios: bool = True
    android: bool = True

    @property
    def js(self) -> bool:
        return self.framework in ("Expo", "React Native", "Capacitor", "Ionic")

    @property
    def label(self) -> str:
        return {"iOS": "iOS app", "Android": "Android app"}.get(self.framework, self.framework)

    def owns(self, rel: str) -> bool:
        return not self.root or rel.startswith(self.root + "/")

    def rel(self, rel: str) -> str:
        """A path inside the project, for matching ("ios/App/Info.plist")."""
        return rel[len(self.root) + 1 :] if self.root else rel

    def at(self, name: str) -> str:
        return f"{self.root}/{name}" if self.root else name


def _folder(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else ""


def _npm_deps(text: str) -> frozenset[str]:
    try:
        data = json.loads(text)
    except ValueError:
        return frozenset()
    out: set[str] = set()
    if isinstance(data, dict):
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            section = data.get(key)
            if isinstance(section, dict):
                out |= {str(k) for k in section}
    return frozenset(out)


def pub_deps(text: str) -> frozenset[str]:
    """Package names under dependencies and dev_dependencies of a pubspec.yaml."""
    out: set[str] = set()
    inside = False
    for line in text.splitlines():
        if _DEP_SECTION.match(line):
            inside = True
        elif line and not line.startswith((" ", "#")):
            inside = False
        elif inside and (m := _DEP_LINE.match(line)):
            out.add(m.group(1))
    return frozenset(out)


def _js_framework(deps: frozenset[str], folder: str, names: set[str]) -> str | None:
    if "expo" in deps:
        return "Expo"
    if "react-native" in deps:
        return "React Native"
    cap = "@capacitor/core" in deps or any(
        f"{folder}/{n}".lstrip("/") in names
        for n in ("capacitor.config.ts", "capacitor.config.json", "capacitor.config.js")
    )
    if cap:
        return "Ionic" if any(d.startswith("@ionic/") for d in deps) else "Capacitor"
    return None


def detect(repo: files.Repo) -> list[Project]:
    names = set(repo.paths)
    found: list[Project] = []
    for rel in repo.paths:
        manifest = rel.endswith(ANDROID_MANIFEST)
        if rel.count("/") > MAX_DEPTH + (ANDROID_MANIFEST.count("/") if manifest else 0):
            continue
        name, folder = files.base(rel), _folder(rel)
        if name == "package.json":
            text = repo.read(rel)
            deps = _npm_deps(text) if text else frozenset()
            fw = _js_framework(deps, folder, names)
            if fw:
                found.append(Project(folder, fw, rel, deps))
        elif name == "pubspec.yaml":
            text = repo.read(rel)
            if text and FLUTTER.search(text):
                found.append(Project(folder, "Flutter", rel, pub_deps(text)))
        elif name == "project.pbxproj" and ".xcodeproj/" in rel:
            root = _folder(_folder(rel))
            found.append(Project(root, "iOS", rel, ios=True, android=False))
        elif name == "Podfile":
            text = repo.read(rel)
            if text and PODFILE_IOS.search(text):  # an app built with CocoaPods, no project kept
                found.append(Project(folder, "iOS", rel, ios=True, android=False))
        elif manifest:
            root = _folder(_folder(_folder(_folder(rel))))
            found.append(Project(root, "Android", rel, ios=False, android=True))
    return _outermost(found)


def _outermost(found: list[Project]) -> list[Project]:
    """Drop a project that sits inside another one (android/ and ios/ of a React Native app)."""
    out: list[Project] = []
    for p in sorted(found, key=lambda p: (p.root.count("/") + (1 if p.root else 0), p.anchor)):
        if any(o.owns(p.anchor) and o is not p for o in out):
            continue
        if any(o.root == p.root for o in out):
            continue
        out.append(p)
    return out
