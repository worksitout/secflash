"""Two things in a mobile app's config files, read as text. Info: a Google or Firebase API key in
google-services.json, GoogleService-Info.plist or a Google Maps key in the Expo config. Such a
key is public by design and must be restricted in Google Cloud, which the repo can't show, so the
finding says "check that". And Expo Updates (EAS Update) on with no code signing in the config,
worded as account hygiene. Key values are never read into a finding.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_rules.model.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules.model import Place

KEYS = "config_keys"
OTA = "ota_updates"
_MAPS = re.compile(
    r"""(?:googleMaps['"]?\s*:\s*\{[^}]*?apiKey|googleMapsApiKey)['"]?\s*:\s*"""
    r"""(?:process\.env\.\w+|['"][^'"]+['"])"""
)
_UPDATES_URL = re.compile(r"""['"]?updates['"]?\s*:\s*\{[^}]*?['"]?url['"]?\s*:""", re.S)
_EXPO_CONFIG = re.compile(r"app\.(?:json|config\.(?:js|ts|cjs|mjs))")


def _keys(repo: files.Repo, proj: Project) -> list[Place]:
    out = []
    for rel in repo.paths:
        if not proj.owns(rel) or files.is_test(rel):
            continue
        name = files.base(rel)
        text = (
            repo.read(rel) if name in ("google-services.json", "GoogleService-Info.plist") else None
        )
        json_key = re.search(r'"(?:current_key|api_key)"', text or "")
        plist_key = re.search(r"<key>API_KEY</key>", text or "")
        if name == "google-services.json" and text and json_key:
            what = "google-services.json holds the app's Firebase and Google API key"
            line = files.line_of(text, json_key.start())
            out.append(Place(KEYS, rel, line, what, Severity.info))
        elif name == "GoogleService-Info.plist" and text and plist_key:
            what = "GoogleService-Info.plist holds the app's Firebase and Google API key"
            line = files.line_of(text, plist_key.start())
            out.append(Place(KEYS, rel, line, what, Severity.info))
        elif proj.framework == "Expo" and _EXPO_CONFIG.fullmatch(name):
            text = repo.read(rel)
            m = _MAPS.search(text) if text else None
            if text and m:
                what = f"{name} holds a Google Maps API key"
                out.append(Place(KEYS, rel, files.line_of(text, m.start()), what, Severity.info))
    return out


def _updates(repo: files.Repo, proj: Project) -> list[Place]:
    if proj.framework != "Expo":
        return []
    configs = [r for r in repo.paths if proj.owns(r) and _EXPO_CONFIG.fullmatch(files.base(r))]
    texts = {r: repo.read(r) or "" for r in configs}
    on = "expo-updates" in proj.deps or any(_UPDATES_URL.search(t) for t in texts.values())
    if not on or any("codeSigningCertificate" in t for t in texts.values()):
        return []
    anchor = next((r for r, t in texts.items() if _UPDATES_URL.search(t)), proj.anchor)
    what = "Expo Updates is on and the config shows no code signing"
    return [Place(OTA, anchor, 0, what, Severity.info)]


def check(repo: files.Repo, proj: Project) -> list[Place]:
    return _keys(repo, proj) + _updates(repo, proj)
