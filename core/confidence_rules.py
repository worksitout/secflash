"""Confidence rules: the table core.confidence reads. The four levels, what a rule and a kind of
finding are, the small tests rules are written with, one ordered rule list per kind of finding,
and KINDS, which maps check id prefixes to those lists. Only data and one-line tests: the
reading of a finding is in core.confidence.
Uses: core.confidence_facts. Used by: core.confidence.
"""

from collections.abc import Callable
from dataclasses import dataclass

from core.confidence_facts import Facts

PROVEN, STRONG, PLAUSIBLE, WEAK = 4, 3, 2, 1


@dataclass(frozen=True)
class Rule:
    level: int
    when: Callable[[Facts], bool]
    reason: str  # {words} are filled from Facts.words()
    hint: str = ""


@dataclass(frozen=True)
class Kind:
    name: str
    prefixes: tuple[str, ...]  # check ids that start with one of these
    rules: tuple[Rule, ...]  # in order; the last one always matches


def always(_: Facts) -> bool:
    return True


def marked_possible(f: Facts) -> bool:
    return f.flag("possible")


def not_shipped(f: Facts) -> bool:
    """Every file the finding is in is a test, example, script, docs or generated file."""
    return bool(f.place)


def local_only(f: Facts) -> bool:
    return f.place in ("a test file", "a development file")


def dev_setup(f: Facts) -> bool:
    """A development or test file by its path, or one the setup-file reader recognised as one
    (worker.jobs.cloud_setup.dev_files: its own comment, what it holds, what builds it)."""
    return local_only(f) or bool(f.evidence.get("dev_setup"))


def has(key: str, *values: object) -> Callable[[Facts], bool]:
    """The evidence field `key` is one of `values`; with no values, it holds anything at all."""

    def check(f: Facts) -> bool:
        got = f.evidence.get(key)
        return got in values if values else bool(got)

    return check


def check_is(*names: str) -> Callable[[Facts], bool]:
    """One of `names` is a dotted part of the check id: "rls_off" in "code.rule.rls_off"."""

    def check(f: Facts) -> bool:
        dotted = f".{f.check_id}."
        return any(f".{n}." in dotted for n in names)

    return check


NOT_LIVE = "Not seen on the live site."
NOT_ATTACKED = "Not confirmed by an attack-style check on the running app."
NOT_STORED = "The request that was sent and the answer are not stored with the issue."
POSSIBLE = Rule(WEAK, marked_possible, "The scanner itself was unsure about this one.")

# --- Packages with known holes (code.dependency, code.exploited) ---------------------------------
PACKAGES = (
    Rule(
        STRONG,
        lambda f: "placeholder" in f.items("notice"),
        "The version in {lockfile} is the empty placeholder npm publishes for a removed package.",
    ),
    Rule(PROVEN, has("on_live_site", True), "The same package and version loads on the live site."),
    Rule(WEAK, has("dev_file", True), "{lockfile} is a development file, not what ships."),
    Rule(WEAK, has("dev_only", True), "Exact version in {lockfile}, but it is a dev-only package."),
    Rule(WEAK, has("code_use", "none"), "In {lockfile}, but nothing in the app imports it."),
    Rule(WEAK, has("code_use", "build"), "In {lockfile}, but only the build uses it."),
    Rule(
        PLAUSIBLE,
        lambda f: f.evidence.get("code_use") == "imported" and bool(f.evidence.get("lowered")),
        "Your code imports the module, but not the part the advisory is about.",
        NOT_LIVE,
    ),
    Rule(
        STRONG,
        has("code_use", "imported"),
        "Exact version in {lockfile}; imported in {imported_in}.",
        NOT_LIVE,
    ),
    Rule(
        PLAUSIBLE,
        lambda f: f.evidence.get("code_use") == "unknown" and bool(f.items("needed_by")),
        "Exact version in {lockfile}; your code does not import it, but {needed_by} needs it.",
        "Whether the part with the hole is used through that package is not known.",
    ),
    Rule(
        PLAUSIBLE,
        always,
        "Exact version in {lockfile}; whether your code imports it is not known.",
        "No import was found for it, and it was not seen on the live site.",
    ),
)

MALWARE = (
    Rule(STRONG, always, "The exact version in {lockfile} is listed as a malicious package."),
)

# from_registry: how many of the finding's packages have their licence from the public registry
# (asked for the exact version in the lockfile), not from the package's own files.
LICENCES = (
    Rule(
        STRONG,
        lambda f: 0 < f.number("package_count") <= f.number("from_registry"),
        "The public registry lists this licence for the exact version in the lockfile.",
        "The package's own files were not read.",
    ),
    Rule(
        STRONG,
        has("from_registry"),
        "Read from the packages' own files; for {from_registry}, from the public registry's "
        "entry for the exact version.",
    ),
    Rule(STRONG, always, "The licence is read from the package's own files."),
)

# --- Risky code patterns (code.pattern.*) --------------------------------------------------------
# Rules that only see a value being set as HTML, not where it comes from. On five open-source
# repos three in four of these were harmless: the value was the app's own, already cleaned HTML.
# The same goes for a stored value a view prints as safe HTML (own-rb-xss-value) or a PHP
# page prints unescaped (own-php-xss-value), or a Razor view hands to Html.Raw
# (own-cs-xss-value).
HTML_VALUE_RULES = {
    "sf/html-from-values",
    "B308",
    "B703",
    "B704",
    "G203",
    "own-rb-xss-value",
    "own-php-xss-value",
    "own-cs-xss-value",
}


def html_from_a_value(f: Facts) -> bool:
    """An unescaped-HTML pattern that one tool found, with no other kind of rule among its hits."""
    rules = f.items("rules")
    return f.check_id == "code.pattern.xss" and bool(rules) and HTML_VALUE_RULES.issuperset(rules)


# Rules that see a form, a serializer or a model that would take every field, not a request
# that sends one: whether a visitor can reach a field that matters is not in that file.
OPEN_FIELDS_RULES = {
    "own-py-allfields",
    "own-php-unguarded",
    "own-php-massassign-fillable",
    "own-rb-massassign-raw",
}


def only_open_fields(f: Facts) -> bool:
    """A mass-assignment finding that rests on nothing but such a rule."""
    rules = f.items("rules")
    return (
        f.check_id == "code.pattern.massassign"
        and bool(rules)
        and OPEN_FIELDS_RULES.issuperset(rules)
    )


PATTERNS = (
    Rule(WEAK, not_shipped, "It is in {file}, {place}."),
    Rule(WEAK, has("helper_folder"), "It is in {file}, {helper}."),
    Rule(
        WEAK,
        only_open_fields,
        "{file} would take every field of the record; no request that sends one was followed.",
        "No path from the request to this line was traced.",
    ),
    Rule(
        STRONG,
        lambda f: f.has_flow,
        "Input was followed from the request to the dangerous call in {file}.",
        NOT_ATTACKED,
    ),
    Rule(
        PLAUSIBLE,
        lambda f: len(f.items("tools")) > 1,
        "Two tools flagged it in {file}, but no path from the request was traced.",
        "No path from the request to this line was traced.",
    ),
    Rule(
        WEAK,
        html_from_a_value,
        "HTML is built from a value in {file}; where the value comes from was not traced.",
        "No path from the request to this line was traced.",
    ),
    Rule(
        PLAUSIBLE,
        always,
        "The pattern is in app code, but no path from the request was traced.",
        "No path from the request to this line was traced.",
    ),
)

# --- Keys in code (code.secret.*) ----------------------------------------------------------------
# value_note is what the scan read around the value (worker.jobs.secret_triage.value_note).
SECRETS = (
    Rule(WEAK, has("value_note", "api_example"), "It is an example value in API documentation."),
    Rule(
        WEAK,
        has("value_note", "ci_test"),
        "It is a value written into a CI file for a test run.",
    ),
    Rule(WEAK, not_shipped, "It is in {file}, {place}."),
    Rule(
        PLAUSIBLE,
        lambda f: f.check_id.startswith("code.secret.generic"),
        "A long random value under a name that sounds like a key. No provider format.",
        "It does not have a provider's own key format.",
    ),
    Rule(
        STRONG,
        always,
        "The value matches the {rule} format and sits in {file}.",
        "Not seen in what the live site sends to browsers.",
    ),
)

# --- Database and route rules read from the repo (code.rule.*) -----------------------------------
REPO_RULES = (
    Rule(WEAK, not_shipped, "It is in {file}, {place}."),
    Rule(
        STRONG,
        check_is(
            "rls_off",
            "rls_no_policy",
            "rls_open",
            "definer_no_path",
            "definer_exposed",
            "view_no_invoker",
            "policy_user_metadata",
            "broad_grant",
            "role_bypassrls",
            "dynamic_sql",
        ),
        "The repo's own SQL files say so, and no other SQL file in the repo changes it.",
        "Not checked against the live database, which may differ.",
    ),
    Rule(
        STRONG,
        check_is("service_key_client"),
        "The service key is named in {file}, which reaches the browser.",
        NOT_LIVE,
    ),
    Rule(
        PLAUSIBLE,
        always,
        "No check was found in the route's own code; one in shared code would not be seen.",
        NOT_ATTACKED,
    ),
)

# --- Setup files: Dockerfile, compose, workflows, hosting config, base images --------------------
SETUP_FILES = (
    Rule(WEAK, dev_setup, "{file} is for local development or tests only."),
    Rule(
        PLAUSIBLE,
        has("hands_off", True),
        "{file} starts another workflow, and that one was not read.",
        "Whether the other workflow runs a pull request's code is not known.",
    ),
    Rule(PLAUSIBLE, not_shipped, "{file} is {place}: it may not be the file that ships."),
    Rule(
        STRONG,
        lambda f: f.check_id.startswith("code.workflow."),
        "The setting is in {file}, a workflow GitHub runs.",
    ),
    Rule(
        PLAUSIBLE,
        lambda f: f.check_id == "code.image.keys",
        "The image named in {file} was read, and a file or setting in it has the shape of a key.",
        "Whether the key still works was not tried.",
    ),
    Rule(
        STRONG,
        lambda f: f.check_id == "code.image.setup",
        "The image named in {file} was read, and the setting is in the image's own build steps.",
    ),
    Rule(
        STRONG,
        lambda f: f.check_id.startswith("code.image."),
        "The image named in {file} was read, and its package versions matched known holes.",
    ),
    Rule(STRONG, always, "The setting is in {file}, which is not a development or example file."),
)

# Other things read from the repo's files: mobile project settings, store rules, agent settings.
REPO_FILES = (
    Rule(WEAK, not_shipped, "It is in {file}, {place}."),
    Rule(STRONG, always, "Read from {file} in the repo.", "Not checked on the running app."),
)

CODE_OTHER = (
    Rule(WEAK, not_shipped, "It is in {file}, {place}."),
    Rule(
        PLAUSIBLE,
        always,
        "Found by reading the code. No confidence rules exist for this kind yet.",
    ),
)

# --- Deep scan (zap.*): ZAP's own confidence decides ---------------------------------------------
ZAP = (
    Rule(WEAK, lambda f: f.zap_confidence == "low", "ZAP reports Low confidence."),
    Rule(WEAK, marked_possible, "ZAP was unsure about this one."),
    Rule(
        STRONG,
        lambda f: f.zap_attacked and f.zap_confidence in ("high", "confirmed"),
        "An attack request got this answer, and ZAP reports High confidence.",
        NOT_STORED,
    ),
    Rule(
        STRONG,
        lambda f: f.zap_confidence in ("high", "confirmed"),
        "ZAP reports High confidence.",
        "A look-only scan reads answers. It does not reproduce the issue.",
    ),
    Rule(PLAUSIBLE, lambda f: f.zap_confidence == "medium", "ZAP reports Medium confidence."),
    Rule(PLAUSIBLE, always, "ZAP reported it without a confidence."),
)

# --- Attack-style checks other than ZAP ----------------------------------------------------------
KEV = (
    Rule(
        STRONG,
        always,
        "A test for a hole attackers use matched the site's answer.",
        NOT_STORED,
    ),
)
API_TEST = (
    Rule(STRONG, always, "The API test saw the failure in the API's own answer.", NOT_STORED),
)

# --- Exposed files, templates and admin panels ---------------------------------------------------
EXPOSED = (
    Rule(PROVEN, always, "The file was downloaded and holds what that kind of file must hold."),
)
NUCLEI = (
    Rule(
        STRONG,
        lambda f: bool(f.items("extracted")),
        "A Nuclei template matched the site's answer and read values from it.",
    ),
    Rule(
        PLAUSIBLE,
        always,
        "A Nuclei template matched the site's answer.",
        "What the template matched is not stored with the issue.",
    ),
)
ADMIN_PANELS = (
    Rule(STRONG, always, "The address answers and the page is recognisably that product."),
)

# --- The logged-in visit (access.*) --------------------------------------------------------------
ACCESS = (
    Rule(WEAK, marked_possible, "It looks like it, but the visit found no proof."),
    Rule(
        PROVEN,
        has("proof", "marker"),
        "Reproduced: another account got an answer holding a value only the first account has.",
    ),
    Rule(
        PROVEN,
        has("proof", "equivalent"),
        "Reproduced: another account got the first account's answer, not its own.",
    ),
    Rule(
        PROVEN,
        check_is("open_without_login"),
        "Reproduced: a request with no login got the same answer.",
    ),
    Rule(STRONG, always, "Seen during the logged-in visit.", "No proof value was stored."),
)

# --- What the site's JavaScript and public addresses give away (re.*) ----------------------------
RE_GUESSED = (
    "client_side_signing",
    "suspicious_links",
    "api_no_rate_limit",
    "overexposed_response",
    "dev_build",
    "client_view_state",
    "dom_secret_key",
    "dom_tokens",
    "dom_hidden_admin",
    "dom_debug_state",
    "dom_client_values",
    "dom_state_data",
)
RE_EXPOSURE = (
    POSSIBLE,
    Rule(
        PLAUSIBLE,
        check_is("api_no_rate_limit"),
        "A short burst of requests was not slowed down.",
        "A limit that starts later would not be seen.",
    ),
    Rule(
        PLAUSIBLE,
        check_is(*RE_GUESSED),
        "Read from what the site sends, but what it means is judged by a pattern.",
    ),
    Rule(PROVEN, always, "Read from what the site sends to every visitor."),
)

# --- Lookalike domains ---------------------------------------------------------------------------
LOOKALIKE = (
    Rule(
        PLAUSIBLE,
        lambda f: f.number("with_mail") > 0,
        "The domains exist and {with_mail} can receive email.",
        "A similar name is not proof of bad intent.",
    ),
    Rule(
        WEAK,
        always,
        "The domains are only registered. A similar name is not proof of bad intent.",
    ),
)

# --- Subdomains, ports and addresses (surface.*) -------------------------------------------------
SURFACE = (
    Rule(
        PLAUSIBLE,
        check_is("cve"),
        "Matched on the version the service announces.",
        "Systems are often patched without the version changing.",
    ),
    Rule(
        STRONG,
        check_is("dangling_cname", "takeover"),
        "The DNS record points at a name nothing answers for.",
        "Whether someone else can claim that name was not tested.",
    ),
    Rule(PROVEN, always, "Read from public DNS, certificate logs or the port's own answer."),
)

WAF = (
    Rule(
        PLAUSIBLE,
        check_is("none"),
        "No sign of a web firewall in the site's answers.",
        "A firewall that leaves no trace in the answers would not be seen.",
    ),
    Rule(PROVEN, always, "Read from the site's own answer."),
)

PRIVACY = (
    Rule(
        STRONG,
        check_is("data_outside_eu"),
        "The requests were seen; where each server is comes from an address database.",
        "An address database can place a server in the wrong country.",
    ),
    Rule(PROVEN, always, "Seen during the page visit."),
)

# --- Hosting accounts. Not rows on the Issues list today; kept for when they are. ---------------
CLOUD = (
    Rule(
        PLAUSIBLE,
        has("advisor"),
        "The provider's own advisor flags it. True as a fact, often intended.",
    ),
    Rule(PROVEN, always, "The provider's own API states the setting."),
)

# --- Site content watch (sitewatch.): what a page shows from outside, compared with its baseline --
SITE_WATCH = (
    Rule(PROVEN, check_is("listed"), "The domain is on the {list} list."),
    Rule(
        STRONG,
        check_is("offsite_form"),
        "The form and the host it posts to were read from the page the site sends.",
        "A sign-in or payment provider you added yourself looks the same.",
    ),
    Rule(
        STRONG,
        check_is("defaced"),
        "The words were read from the page's title or top heading.",
        "A post about a break-in can carry the same words.",
    ),
    Rule(
        PLAUSIBLE,
        always,
        "The page changed between two looks from outside.",
        "A redesign or a tool you added yourself can look the same.",
    ),
)

UNKNOWN = (
    POSSIBLE,
    Rule(PLAUSIBLE, always, "No confidence rules exist for this kind of finding yet."),
)


def seen(reason: str) -> tuple[Rule, ...]:
    """A kind that is always proven: the scan read it off the site's real answer."""
    return (Rule(PROVEN, always, reason),)


# The first kind whose prefix the check id starts with decides which rule list is read.
KINDS: tuple[Kind, ...] = (
    Kind("Packages with known holes", ("code.dependency", "code.exploited"), PACKAGES),
    Kind("Malicious packages", ("code.malicious",), MALWARE),
    Kind("Licences", ("code.license.",), LICENCES),
    Kind("Risky code patterns", ("code.pattern.",), PATTERNS),
    Kind("Keys in code", ("code.secret.",), SECRETS),
    Kind("Database and route rules in the repo", ("code.rule.",), REPO_RULES),
    Kind(
        "Setup files",
        (
            "code.config.",
            "code.workflow.",
            "code.container.",
            "code.compose.",
            "code.hosting.",
            "code.image.",
        ),
        SETUP_FILES,
    ),
    Kind(
        "Mobile, store and agent settings",
        ("code.mobile.", "code.store.", "code.agent."),
        REPO_FILES,
    ),
    Kind("JavaScript libraries copied into the repo", ("code.jslib.",), REPO_FILES),
    Kind("Other code findings", ("code.",), CODE_OTHER),
    Kind("Deep scan (ZAP)", ("zap.",), ZAP),
    Kind("Known-exploited holes", ("kev.",), KEV),
    Kind("API testing", ("api.",), API_TEST),
    Kind("Exposed files", ("exposed.",), EXPOSED),
    Kind("Nuclei templates", ("nuclei.",), NUCLEI),
    Kind("Admin panels", ("admin_panel.",), ADMIN_PANELS),
    Kind("Logged-in visit", ("access.",), ACCESS),
    Kind("What the site gives away", ("re.",), RE_EXPOSURE),
    Kind("Lookalike domains", ("lookalike.",), LOOKALIKE),
    Kind("Subdomains and ports", ("surface.",), SURFACE),
    Kind("Web firewall", ("waf.",), WAF),
    Kind("Privacy", ("privacy.",), PRIVACY),
    Kind("Headers", ("headers.",), seen("Read from the site's own answer.")),
    Kind("Certificate", ("tls.",), seen("Read from the certificate the site presents.")),
    Kind("Domain", ("domain.",), seen("Read from the domain's public registration record.")),
    Kind("DNS and email records", ("email.", "dns."), seen("Read from the public DNS records.")),
    Kind("CORS", ("cors.",), seen("Read from the site's answers to test requests.")),
    Kind(
        "Cookies, scripts and mixed content",
        ("cookies.", "scripts.", "mixed_content"),
        seen("Seen during the page visit."),
    ),
    Kind("Keys in public JavaScript", ("keys.",), seen("Read from a script the live site sends.")),
    Kind(
        "Libraries on the live site",
        ("libs.",),
        seen("The library and its version were read from a script the live site loads."),
    ),
    Kind("Mobile build file", ("build.",), seen("Read from the build file that was uploaded.")),
    Kind("Speed", ("speed.",), seen("Measured by PageSpeed Insights.")),
    Kind("Speed for real visitors", ("crux.",), seen("Measured from real visits to the site.")),
    Kind("Uptime", ("uptime.",), seen("The site did not answer the uptime check.")),
    Kind("Load test", ("load.",), seen("Measured during the load test.")),
    Kind("Hosting accounts", ("cloud.",), CLOUD),
    Kind("Site content watch", ("sitewatch.",), SITE_WATCH),
)
UNKNOWN_KIND = Kind("Unknown", (), UNKNOWN)
