"""SF-SEC codes for what the pages load: third-party scripts (400) and privacy and cookies (500),
with our preset text.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.
"""

from core.codes.data_map import DATA_MAP
from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import mdn_header, owasp_cs

SITE_PAGES: list[Code] = [
    # 400 Third-party scripts
    Code(
        "SF-SEC-401",
        "New third-party script",
        ("scripts.new_third_party",),
        attack=("T1189",),
        sources=("page_visit",),
        preset=Preset(
            why="Every outside script runs with the same power as your own code: it can read "
            "what visitors type. A new one should be one you added on purpose.",
            steps=(
                "Check you (or a plugin you installed) added this script.",
                "If not, find where it comes from and remove it.",
                "If it is wanted, allow its host in your CSP.",
            ),
            refs=(owasp_cs("Third_Party_Javascript_Management"),),
        ),
        owasp=("A08",),
        cwe=(829,),
    ),
    Code(
        "SF-SEC-402",
        "Third-party script on a sensitive page",
        ("scripts.third_party_on_sensitive_page",),
        passed="No outside scripts on login or payment pages",
        sources=("page_visit",),
        preset=Preset(
            why="Scripts from other companies on login or payment pages can read passwords and "
            "card numbers as they are typed. Card skimming works exactly this way.",
            steps=(
                "Remove analytics, chat and ad scripts from login, sign-up and checkout pages.",
                "Keep only what the page needs (your payment provider's own script).",
            ),
        ),
        owasp=("A08",),
        cwe=(829,),
    ),
    Code(
        "SF-SEC-403",
        "Outdated JavaScript library",
        ("libs.",),
        passed="No JavaScript libraries with known holes",
        sources=("js_checks",),
        catch_all=True,
        preset=Preset(
            why="This library version has published security holes. Attackers look for the "
            "version string and try the known exploits.",
            steps=(
                "Update the library named in the evidence to the fixed version (npm install "
                "name@latest, or replace the copied file).",
                "Rebuild, deploy, then re-check this issue.",
            ),
            refs=(owasp_cs("Vulnerable_Dependency_Management"),),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
    Code(
        "SF-SEC-404",
        "Outdated library with a hole attackers are using",
        ("libs.exploited.",),
        # No fixed "passed" text: js_checks says so only when the KEV list was there to check.
        attack=("T1189",),
        sources=("js_checks",),
        preset=Preset(
            why="CISA's Known Exploited Vulnerabilities list says this hole in the library is "
            "being used in real attacks now, not just that it exists. Sites running it are "
            "found and tried automatically.",
            steps=(
                "Update the library named in the evidence to the fixed version today, or "
                "remove it if nothing needs it.",
                "Rebuild, deploy, then re-check this issue.",
                "CISA gives US agencies a due date to fix it (in the evidence); treat it as "
                "the latest date for yours too.",
            ),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
    Code("SF-SEC-499", "Other script finding", ("scripts.",), catch_all=True),
    # 500 Privacy and cookies
    Code(
        "SF-SEC-501",
        "Cookie flags missing",
        ("cookies.weak_flags",),
        passed="Cookies set with Secure, HttpOnly and SameSite",
        sources=("page_visit",),
        preset=Preset(
            why="A login cookie without HttpOnly can be stolen by any injected script; without "
            "Secure it can travel over plain http; without SameSite other sites can send it.",
            steps=(
                "Set session cookies with Secure, HttpOnly and SameSite=Lax (or Strict).",
                "In most frameworks this is one setting on the session or cookie options.",
            ),
            snippet=Snippet(
                "HTTP header", "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax"
            ),
            examples=(
                Snippet(
                    "Express",
                    'res.cookie("session", value, {\n'
                    '  secure: true, httpOnly: true, sameSite: "lax",\n})',
                ),
                Snippet(
                    "Next.js",
                    'import { cookies } from "next/headers"\n'
                    "const store = await cookies()\n"
                    'store.set("session", value, {\n'
                    '  secure: true, httpOnly: true, sameSite: "lax",\n})',
                ),
                Snippet(
                    "Django",
                    "# settings.py\nSESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\n"
                    'SESSION_COOKIE_SAMESITE = "Lax"',
                ),
                Snippet(
                    "php.ini",
                    "session.cookie_secure = 1\nsession.cookie_httponly = 1\n"
                    "session.cookie_samesite = Lax",
                ),
            ),
            false_alarm="Cookies a script must read (a theme or consent choice) can't be HttpOnly; "
            "that's fine when they hold no login.",
            refs=(mdn_header("Set-Cookie"), owasp_cs("Session_Management")),
        ),
        owasp=("A02",),
        cwe=(614, 1004),
    ),
    Code(
        "SF-SEC-502",
        "Third-party cookies before consent",
        ("cookies.third_party_before_consent",),
        passed="No third-party cookies before consent",
        sources=("page_visit",),
        preset=Preset(
            why="Under the GDPR and ePrivacy rules, tracking cookies need the visitor's consent "
            "first. Setting them on page load is what regulators fine.",
            steps=(
                "Load the scripts that set these cookies only after the visitor accepts.",
                "Most consent tools can hold scripts back until consent; check yours is wired "
                "to these.",
            ),
        ),
    ),
    Code(
        "SF-SEC-503",
        "Sensitive data in browser storage",
        ("privacy.browser_storage",),
        passed="No login tokens or emails in browser storage",
        sources=("page_visit",),
        preset=Preset(
            why="Any script on the page can read localStorage and sessionStorage, third-party "
            "tags included. One bad or hijacked script can copy a login token from there; "
            "personal data there is readable by every tag on the page.",
            steps=(
                "Keep the login session in an HttpOnly cookie, which scripts can't read.",
                "Don't keep emails or other personal data in browser storage unless the page "
                "really needs it, and clear it on logout.",
            ),
            examples=(
                Snippet(
                    "Express",
                    "// set the session as a cookie instead of returning a token to store\n"
                    'res.cookie("session", token, {\n'
                    '  secure: true, httpOnly: true, sameSite: "lax",\n})',
                ),
            ),
            false_alarm="Some single-page sign-in libraries keep short-lived tokens in storage by "
            "design; the risk is lower with a strict CSP and few third-party scripts.",
            refs=(
                owasp_cs("HTML5_Security"),
                (
                    "MDN: localStorage",
                    "https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage",
                ),
            ),
        ),
        owasp=("A01",),
        cwe=(922,),
    ),
    Code(
        "SF-SEC-504",
        "Data sent outside the EU",
        ("privacy.data_outside_eu",),
        passed="No visitor data sent outside the EU",
        sources=("page_visit",),
        preset=Preset(
            why="Under the GDPR, sending personal data outside the EU (a visitor's IP address "
            "counts) needs a legal basis, such as the EU-US Data Privacy Framework or standard "
            "contractual clauses. The page makes visitors' browsers do exactly that.",
            steps=(
                "Go through the companies in the evidence and check each one's data processing "
                "terms for the Data Privacy Framework or standard contractual clauses.",
                "Load the ones you can't cover only after consent, or swap them for an "
                "EU-hosted alternative (self-hosted fonts, EU analytics).",
                "Name the remaining transfers in your privacy policy.",
            ),
            false_alarm="A server's country isn't the company's home, and a company can keep EU "
            "data in the EU behind a US address; check the company, not only the server.",
            refs=(
                ("GDPR chapter 5: transfers", "https://gdpr-info.eu/chapter-5/"),
                ("Data Privacy Framework list", "https://www.dataprivacyframework.gov/"),
            ),
        ),
    ),
    *DATA_MAP,
    Code("SF-SEC-599", "Other privacy finding", ("privacy.", "cookies."), catch_all=True),
]
