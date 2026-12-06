"""SF codes for the Threats area (SF-THR): a known hole in what you run, a malicious package, a
product-name match with no version, and a serious threat not on your stack, with our preset text.
Threats are not report findings, so this group sits outside core.codes.GROUPS: a report never gets
a fifth tab or score, and the Issue codes docs page still lists them (core.codes.export).
Uses: core.codes.model. Used by: core.codes, app.services.threats, worker.jobs.threats.
"""

from core.codes.model import Code, Group, Preset, Subgroup

THREATS_GROUP = Group(
    "threats",
    "THR",
    "Threats",
    (
        Subgroup(100, "Known holes in what you run"),
        Subgroup(200, "Malicious packages"),
        Subgroup(300, "Possible matches"),
        Subgroup(400, "Serious threats elsewhere"),
    ),
)

OSV_REF = ("OSV: the open source vulnerability database", "https://osv.dev/")
KEV_REF = (
    "CISA: Known Exploited Vulnerabilities",
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
)
SUPPLY_CHAIN = ("A03",)  # OWASP Top 10:2025 Software Supply Chain Failures

THREATS: tuple[Code, ...] = (
    Code(
        "SF-THR-101",
        "Known hole in an app's package",
        ("threat.package",),
        attack=("T1190",),
        owasp=SUPPLY_CHAIN,
        cwe=(1395,),
        preset=Preset(
            why="A new advisory names a package version your app's code uses.",
            steps=(
                "Run the command on the threat's row, or raise the version in your manifest.",
                "Rebuild the lockfile and deploy.",
                "The next code scan refreshes the inventory and closes the match.",
            ),
            false_alarm="A dev-only package doesn't ship to users, so it ranks lower.",
            refs=(OSV_REF,),
        ),
    ),
    Code(
        "SF-THR-102",
        "Known hole in a frontend library",
        ("threat.frontend",),
        owasp=SUPPLY_CHAIN,
        cwe=(1395,),
        preset=Preset(
            why="A new advisory names a library version your pages load in visitors' browsers.",
            steps=(
                "Update the library in your bundle or the tag that loads it.",
                "Deploy.",
                "The next report sees the new version and closes the match.",
            ),
            refs=(OSV_REF,),
        ),
    ),
    Code(
        "SF-THR-103",
        "Known hole in a server package",
        ("threat.server",),
        attack=("T1068",),
        owasp=SUPPLY_CHAIN,
        cwe=(1395,),
        preset=Preset(
            why="A new advisory names a package version installed on your server.",
            steps=(
                "Run the command on the threat's row.",
                "Restart what uses the package, or reboot after a kernel update.",
                "The next server audit closes the match.",
            ),
            refs=(OSV_REF,),
        ),
    ),
    Code(
        "SF-THR-201",
        "Malicious package",
        ("threat.malicious",),
        attack=("T1195.001",),
        owasp=SUPPLY_CHAIN,
        cwe=(506,),
        preset=Preset(
            why="A package you use was published to attack the people who install it.",
            steps=(
                "Remove the package from the project and the lockfile.",
                "Rotate every secret the machines that installed it could read.",
                "Check the lockfile history for when it came in.",
            ),
            refs=(OSV_REF,),
        ),
    ),
    Code(
        "SF-THR-301",
        "Product name matches, version unknown",
        ("threat.product",),
        preset=Preset(
            why="A new CVE names a product you seem to run, but has no package data yet.",
            steps=(
                "Check the advisory for the versions it covers.",
                "Update if yours is one of them.",
            ),
            false_alarm="Names can match by chance: this is why it says May affect you.",
            refs=(KEV_REF,),
        ),
    ),
    Code(
        "SF-THR-401",
        "Serious threat, not on your stack",
        ("threat.watching",),
        preset=Preset(
            why="A serious hole is out there, but nothing in your inventory matches it.",
            steps=("Nothing to do unless you know you run it somewhere SecFlash can't see.",),
            refs=(OSV_REF, KEV_REF),
        ),
    ),
)
