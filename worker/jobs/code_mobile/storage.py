"""Sign-in tokens in storage that isn't encrypted, a guess from names: AsyncStorage.setItem (React
Native, Expo), shared_preferences setString (Flutter) and localStorage or Preferences.set
(Capacitor) called with a key named token, session, jwt, password, refresh or the like. Push and
device tokens, themes and similar are left out. A Supabase client set up with
`storage: AsyncStorage` is its documented default: it is reported as such, in plain words, never
as a mistake. Info only. Misses a name built at run time and a token stored under an innocent name.
Uses: re, worker.jobs.code_mobile (files, project, secrets), worker.jobs.code_rules.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_mobile.secrets import norm
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place

KIND = "plain_storage"
SECURE_LIBS = {
    "expo-secure-store": "expo-secure-store",
    "react-native-keychain": "react-native-keychain",
    "flutter_secure_storage": "flutter_secure_storage",
}
_TOKENISH = re.compile(
    r"(?:^|_)(?:ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|ID_?TOKEN|USER_?TOKEN|TOKEN|JWT|SESSION|"
    r"PASSWORD|PASSWD|CREDENTIALS?|SECRET)(?:_|$)"
)
_NOT_SECRET = re.compile(
    r"(?:^|_)(?:PUSH|FCM|APNS|DEVICE|NOTIFICATION|CSRF|THEME|ONBOARD\w*)(?:_|$)"
)
_ASYNC = re.compile(r"""\bAsyncStorage\.setItem\(\s*(?:(['"`])([^'"`]+)\1|([A-Za-z_][\w.]*))""")
_WEB = re.compile(
    r"""\blocalStorage\.setItem\(\s*(?:(['"`])([^'"`]+)\1|([A-Za-z_][\w.]*))"""
    r"""|\bPreferences\.set\(\s*\{\s*key:\s*(?:(['"`])([^'"`]+)\4|([A-Za-z_][\w.]*))"""
)
_PREFS = re.compile(r"""\.setString(?:List)?\(\s*(?:(['"])([^'"]+)\1|([A-Za-z_][\w.]*))""")
_SUPABASE_ASYNC = re.compile(r"storage\s*:\s*AsyncStorage\b")


def tokenish(name: str) -> bool:
    n = norm(name.rsplit(".", 1)[-1])
    return bool(_TOKENISH.search(n)) and not _NOT_SECRET.search(n)


def _names(m: re.Match[str]) -> str:
    groups = [g for g in m.groups() if g and g not in ("'", '"', "`")]
    return groups[-1] if groups else ""


def _hits(clean: str, rx: re.Pattern[str]) -> list[tuple[int, str]]:
    return [(m.start(), _names(m)) for m in rx.finditer(clean) if tokenish(_names(m))]


def check(repo: files.Repo, proj: Project) -> list[Place]:
    secure = next((lib for lib in SECURE_LIBS if lib in proj.deps), "")
    hint = f" ({secure} is already a dependency)" if secure else ""
    out: list[Place] = []
    for rel in repo.paths:
        if not proj.owns(rel) or files.is_test(rel) or not rel.endswith(files.SOURCE_EXTS):
            continue
        text = repo.read(rel)
        if not text:
            continue
        clean = browserkeys.strip_comments(text)
        found: list[tuple[int, str]] = []
        if proj.framework in ("Expo", "React Native"):
            found += [(o, f"AsyncStorage keeps {n}") for o, n in _hits(clean, _ASYNC)]
            m = _SUPABASE_ASYNC.search(clean)
            if m and "createClient" in clean:
                found.append((m.start(), "the Supabase client keeps its session in AsyncStorage"))
        elif proj.framework in ("Capacitor", "Ionic"):
            found += [(o, f"plain web storage keeps {n}") for o, n in _hits(clean, _WEB)]
        elif proj.framework == "Flutter" and "shared_preferences" in clean:
            found += [(o, f"shared_preferences keeps {n}") for o, n in _hits(clean, _PREFS)]
        for offset, what in found:
            soft = "Supabase" in what
            note = " (its documented default)" if soft else ""
            out.append(
                Place(KIND, rel, files.line_of(clean, offset), f"{what}{note}{hint}", Severity.info)
            )
    return list(dict.fromkeys(out))
