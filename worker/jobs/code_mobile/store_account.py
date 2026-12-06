"""Store rules about accounts, read as text from a mobile app's code. Account deletion: the app
creates accounts (Supabase signUp, Firebase createUserWithEmailAndPassword, Clerk useSignUp,
Amplify signUp, Appwrite account.create, or a sign-up/register screen file) and nothing in the repo,
app or server side, looks like deleting one (deleteUser, user.delete(), a delete-account route,
function, screen or file name). Apple guideline 5.1.1(v) and Google Play's account deletion
requirement. Sign in with Apple: Google or Facebook (and the like) sign-in with no Apple or
equivalent option (guideline 4.8). Both are guesses worded "it looks like". Info only.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_rules.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place

DELETION = "account_deletion"
APPLE = "apple_signin"
SERVER_EXTS = (*files.SOURCE_EXTS, ".py", ".sql", ".go", ".rb", ".php", ".java", ".kt", ".swift")
_SIGNUP = re.compile(
    r"\.auth\.signUp\(|createUserWithEmailAndPassword\(|\buseSignUp\(|\bsignUp\.create\(|"
    r"\bAuth\.signUp\(|\bsignUp\(\s*\{|\baccount\.create\(|screen_hint['\"]?\s*:\s*['\"]signup"
)
_SIGNUP_FILE = re.compile(
    r"(?i)^(?:sign[-_]?up|register|registration|create[-_]?account)(?:[-_](?:screen|page|view))?$"
)
_DELETE_TEXT = re.compile(
    r"(?i)delete[-_ ]?(?:my[-_ ]?)?(?:account|user)\b|account[-_ ]?deletion|remove[-_ ]?account"
    r"|\.admin\.deleteUser|currentUser[!?]?\.delete\(|\buser\.delete\("
)
_THIRD = re.compile(
    r"GoogleSignin|google_sign_in|GoogleAuthProvider|FacebookAuthProvider|FacebookAuth\b|"
    r"fbsdk|flutter_facebook_auth|signInWithGoogle|capacitor-google-auth|"
    r"provider\s*:\s*['\"](?:google|facebook|twitter|linkedin(?:_oidc)?|amazon)['\"]|"
    r"expo-auth-session/providers/(?:google|facebook)|(?:Google|Facebook)\.useAuthRequest"
)
_APPLE = re.compile(
    r"expo-apple-authentication|react-native-apple-authentication|AppleAuthentication|\bappleAuth\b|"
    r"sign_in_with_apple|SignInWithApple|apple-sign-in|signInWithApple|AppleAuthProvider|"
    r"provider\s*:\s*['\"]apple['\"]|OAuthProvider\(\s*['\"]apple\.com"
)


def _sources(repo: files.Repo, proj: Project) -> list[tuple[str, str]]:
    out = []
    for rel in repo.paths:
        if proj.owns(rel) and rel.endswith(files.SOURCE_EXTS) and not files.is_test(rel):
            text = repo.read(rel)
            if text:
                out.append((rel, browserkeys.strip_comments(text)))
    return out


def _first(sources: list[tuple[str, str]], rx: re.Pattern[str]) -> tuple[str, int] | None:
    for rel, clean in sources:
        if m := rx.search(clean):
            return rel, files.line_of(clean, m.start())
    return None


def _repo_deletes(repo: files.Repo) -> bool:
    """Whether anything in the whole repo looks like deleting an account, app or server side."""
    for rel in repo.paths:
        if _DELETE_TEXT.search(rel):
            return True
    for rel in repo.paths:
        if rel.endswith(SERVER_EXTS) and not files.is_test(rel):
            text = repo.read(rel)
            if text and _DELETE_TEXT.search(text):
                return True
    return False


def account_deletion(
    repo: files.Repo, proj: Project, sources: list[tuple[str, str]]
) -> list[Place]:
    found = _first(sources, _SIGNUP)
    if found is None:
        screen = next(
            (r for r, _ in sources if _SIGNUP_FILE.match(files.base(r).rsplit(".", 1)[0])), None
        )
        found = (screen, 0) if screen else None
    if found is None or _repo_deletes(repo):
        return []
    what = "the app creates accounts and no way to delete one was found"
    return [Place(DELETION, found[0], found[1], what, Severity.info)]


def apple_signin(proj: Project, sources: list[tuple[str, str]]) -> list[Place]:
    if not proj.ios:
        return []
    third = _first(sources, _THIRD)
    deps = " ".join(sorted(proj.deps))
    if third is None or _APPLE.search(deps) or _first(sources, _APPLE):
        return []
    what = "third-party sign-in is offered and no Sign in with Apple was found"
    return [Place(APPLE, third[0], third[1], what, Severity.info)]


def check(repo: files.Repo, proj: Project) -> list[Place]:
    if proj.framework in ("iOS", "Android"):
        return []  # these two store rules read JS and Dart sources, not native Swift or Kotlin
    sources = _sources(repo, proj)
    return account_deletion(repo, proj, sources) + apple_signin(proj, sources)
