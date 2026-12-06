"""SF codes for the hosting account checks, with our preset text: who can get into an account and
how sign-ups are guarded. Cloudflare members without 2FA and stale API tokens (SF-CLD-313, 314),
Vercel's leaked token, domains, firewall and team default (404 to 408), and Supabase members
without MFA and login settings (529 to 533).
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset

AUTH = ("A07",)  # OWASP Top 10:2025 Authentication Failures
MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
NO_SECOND_FACTOR = 308  # CWE: use of single-factor authentication
WEAK_PASSWORDS = 521  # CWE: weak password requirements
NO_THROTTLE = 307  # CWE: improper restriction of excessive authentication attempts

CF_2FA_REF = (
    "Cloudflare: two-factor authentication",
    "https://developers.cloudflare.com/fundamentals/user-profiles/2fa/",
)
CF_TOKENS_REF = (
    "Cloudflare: account API tokens",
    "https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/",
)
VERCEL_TOKENS_REF = (
    "Vercel: access tokens",
    "https://vercel.com/docs/rest-api#creating-an-access-token",
)
VERCEL_DOMAINS_REF = ("Vercel: domains", "https://vercel.com/docs/domains")
VERCEL_FIREWALL_REF = ("Vercel: Firewall", "https://vercel.com/docs/vercel-firewall")
VERCEL_PROTECT_REF = (
    "Vercel: Deployment Protection",
    "https://vercel.com/docs/deployment-protection",
)
SB_MFA_REF = (
    "Supabase: multi-factor authentication for your account",
    "https://supabase.com/docs/guides/platform/multi-factor-authentication",
)
SB_EMAIL_REF = (
    "Supabase: password-based auth",
    "https://supabase.com/docs/guides/auth/passwords",
)
SB_PASSWORD_REF = (
    "Supabase: password security",
    "https://supabase.com/docs/guides/auth/password-security",
)
SB_CAPTCHA_REF = (
    "Supabase: captcha protection",
    "https://supabase.com/docs/guides/auth/auth-captcha",
)

_RECHECK = "Run the check on the Cloud page to confirm."
_IDS_ONLY = (
    "SecFlash keeps member ids and a count, never names or email addresses. Match the ids in "
    "the provider's member list."
)


def _no_second_factor(
    number: int, where: str, word: str, steps: tuple[str, ...], ref: tuple[str, str]
) -> Code:
    """A member without a second factor reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{where} member logs in without {word}",
        (f"cloud.{where.lower()}.member_no_{word.lower()}.",),
        attack=("T1078",),
        owasp=AUTH,
        cwe=(NO_SECOND_FACTOR,),
        preset=Preset(
            why=f"At least one member of this {where} account logs in with a password alone. "
            "One reused or phished password is then enough to get into the account, and with "
            "it your DNS, data and deployments.",
            steps=(*steps, _RECHECK),
            false_alarm="A member who signs in through single sign-on that asks for a second "
            "factor is covered there: mark it as expected. " + _IDS_ONLY,
            refs=(ref,),
        ),
    )


ACCOUNTS: tuple[Code, ...] = (
    _no_second_factor(
        313,
        "Cloudflare",
        "2FA",
        (
            "In Cloudflare, open Manage Account, Members to see who has no 2FA.",
            "Ask each one to turn it on under My Profile, Authentication.",
            "Then require 2FA for all members on the same Members page.",
        ),
        CF_2FA_REF,
    ),
    Code(
        "SF-CLD-314",
        "Cloudflare API tokens are old or unused",
        ("cloud.cloudflare.stale_tokens.",),
        attack=("T1078",),
        owasp=AUTH,
        preset=Preset(
            why="Some of the account's API tokens haven't been used in 90 days, or are over a "
            "year old with no end date. A forgotten token still works for whoever finds it in "
            "an old script, a laptop or a CI log.",
            steps=(
                "In Cloudflare, open Manage Account, Account API Tokens.",
                "Delete the tokens nothing uses any more.",
                "Roll the old ones, and give each new token an end date.",
                _RECHECK,
            ),
            false_alarm="A token for a job that runs a few times a year looks unused. Only "
            "tokens owned by the account are read, not ones under a person's profile, and "
            "only their ids and dates are kept.",
            refs=(CF_TOKENS_REF,),
        ),
    ),
    Code(
        "SF-CLD-404",
        "Vercel marked an access token as leaked",
        ("cloud.vercel.token_leaked.",),
        attack=("T1552",),
        owasp=AUTH,
        cwe=(798,),
        preset=Preset(
            why="Vercel found one of your access tokens somewhere public, such as a repo or a "
            "log. Vercel has no read-only tokens, so whoever holds it can deploy code and "
            "change projects as you.",
            steps=(
                "In Vercel, open Account Settings, Tokens.",
                "Delete the token marked as leaked.",
                "Create a new one for whatever used it, with an end date.",
                "Look through the team's Activity for deploys or changes you didn't make.",
            ),
            false_alarm="If the token is already deleted, the finding goes at the next check.",
            refs=(VERCEL_TOKENS_REF,),
        ),
    ),
    Code(
        "SF-CLD-405",
        "Domain on Vercel is about to run out",
        ("cloud.vercel.domain_expiring.",),
        attack=("T1584.001",),
        preset=Preset(
            why="A domain bought through Vercel runs out within 30 days, or already has. When "
            "it lapses the site and its email stop, and someone else can register it and "
            "receive what was meant for you.",
            steps=(
                "In Vercel, open Domains and find the domain.",
                "Renew it, and turn on auto-renewal.",
                "Check the card on the account still works.",
            ),
            false_alarm="A domain you mean to let go can be marked as expected, once nothing "
            "points at it any more.",
            refs=(VERCEL_DOMAINS_REF,),
        ),
    ),
    Code(
        "SF-CLD-406",
        "Domain isn't verified on Vercel",
        ("cloud.vercel.domain_unverified.",),
        attack=("T1584.001",),
        owasp=MISCONFIG,
        preset=Preset(
            why="Vercel can't confirm this domain is yours. It may not serve your project, and "
            "until it's verified another Vercel account can add the same domain and claim it.",
            steps=(
                "In Vercel, open Domains and select the domain.",
                "Add the DNS record Vercel asks for at your DNS provider.",
                "If you no longer use the domain, remove it from Vercel.",
                _RECHECK,
            ),
            false_alarm="A domain added minutes ago shows this until its DNS record is seen.",
            refs=(VERCEL_DOMAINS_REF,),
        ),
    ),
    Code(
        "SF-CLD-407",
        "Vercel firewall is off",
        ("cloud.vercel.firewall_off.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="The Vercel firewall is switched off for this project. Vercel still stops "
            "large floods by itself, but your own rules, rate limits, bot protection and "
            "managed rulesets don't run.",
            steps=(
                "In Vercel, open the project's Firewall tab.",
                "Turn the firewall on.",
                "Add a rate limit for your login and API paths.",
                _RECHECK,
            ),
            false_alarm="A project behind another firewall, such as Cloudflare, is covered "
            "there: mark it as expected.",
            refs=(VERCEL_FIREWALL_REF,),
        ),
    ),
    Code(
        "SF-CLD-408",
        "New Vercel projects start with public previews",
        ("cloud.vercel.team_default_protection.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="The team's default gives a new project no deployment protection. Its preview "
            "deployments are then open to anyone with the link until someone remembers to "
            "protect them, and previews often run with test data or weaker settings.",
            steps=(
                "In Vercel, open the team's Settings, Deployment Protection.",
                "Set the default for new projects to Vercel Authentication.",
            ),
            false_alarm="A team that only hosts public sites and open previews can mark it as "
            "expected.",
            refs=(VERCEL_PROTECT_REF,),
        ),
    ),
    _no_second_factor(
        529,
        "Supabase",
        "MFA",
        (
            "In Supabase, open the organization's Team page to see who has no MFA.",
            "Ask each one to add an authenticator app under Account, Security.",
            "On Pro or higher, then require MFA for the organization.",
        ),
        SB_MFA_REF,
    ),
    Code(
        "SF-CLD-530",
        "Supabase sign-ups skip email confirmation",
        ("cloud.supabase.email_unconfirmed.",),
        owasp=AUTH,
        cwe=(287,),
        preset=Preset(
            why="New users are logged in without proving they own their email address. Anyone "
            "can sign up as a customer, or with an address at your own domain, which matters "
            "wherever your policies trust an email or its domain.",
            steps=(
                "In Supabase, open Authentication, Sign In / Providers, Email.",
                "Turn on Confirm email.",
                "Check that your sign-up screen tells people to look for the email.",
                _RECHECK,
            ),
            false_alarm="An app that only lets in people you invite, or never trusts the "
            "email address for anything, can mark it as expected.",
            refs=(SB_EMAIL_REF,),
        ),
    ),
    Code(
        "SF-CLD-531",
        "Supabase allows short passwords",
        ("cloud.supabase.weak_passwords.",),
        attack=("T1110",),
        owasp=AUTH,
        cwe=(WEAK_PASSWORDS,),
        preset=Preset(
            why="The project accepts passwords shorter than 8 characters. Short passwords are "
            "the first ones a guessing attack tries, and Supabase's default minimum is 6.",
            steps=(
                "In Supabase, open Authentication, Sign In / Providers, Email.",
                "Set the minimum password length to 8 or more.",
                "People with a shorter password keep it until they next change it.",
            ),
            false_alarm="If nobody logs in with a password (magic links or social login "
            "only), mark it as expected.",
            refs=(SB_PASSWORD_REF,),
        ),
    ),
    Code(
        "SF-CLD-532",
        "Supabase doesn't check passwords against known leaks",
        ("cloud.supabase.no_leaked_password_check.",),
        attack=("T1110.004",),
        owasp=AUTH,
        cwe=(WEAK_PASSWORDS,),
        preset=Preset(
            why="People can pick a password that's already in a known leak. Those are what "
            "password guessers try first. The check needs the Pro plan or higher, so on Free "
            "this is a note, not a fault.",
            steps=(
                "On Pro or higher, open Authentication, Sign In / Providers, Email.",
                "Turn on Prevent use of leaked passwords.",
                "On Free, a longer minimum length and a captcha do part of the job.",
            ),
            false_alarm="Shows only when Supabase's own advisor hasn't already said it. If "
            "nobody logs in with a password, mark it as expected.",
            refs=(SB_PASSWORD_REF,),
        ),
    ),
    Code(
        "SF-CLD-533",
        "Supabase sign-up and login have no captcha",
        ("cloud.supabase.no_captcha.",),
        attack=("T1110",),
        owasp=AUTH,
        cwe=(NO_THROTTLE,),
        preset=Preset(
            why="Nothing tells a person from a script on sign-up, login and password reset. "
            "Scripts can then create fake accounts, send your confirmation emails to strangers "
            "and try passwords as fast as the rate limits allow.",
            steps=(
                "Create a Turnstile or hCaptcha site key.",
                "In Supabase, open Authentication, Attack Protection and turn on captcha.",
                "Send the captcha token from your sign-up and login forms.",
                _RECHECK,
            ),
            false_alarm="An app with sign-ups closed, or behind your own login, can mark it "
            "as expected.",
            refs=(SB_CAPTCHA_REF,),
        ),
    ),
)
