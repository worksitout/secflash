"""SF code for an app that's down (SF-UPT). SSL and domain issues found by the uptime side already
have their report codes (SF-SEC-204, SF-SEC-205, SF-EML-201) and keep them. Uptime is Monitoring,
not a report, so this group sits outside core.codes.GROUPS.
Uses: core.codes.model. Used by: core.codes, core.codes.export.
"""

from core.codes.model import Code, Group, Preset, Subgroup

UPTIME_GROUP = Group("uptime", "UPT", "Uptime", (Subgroup(100, "Availability"),))

UPTIME: tuple[Code, ...] = (
    Code(
        "SF-UPT-101",
        "App is down",
        ("uptime.down",),
        preset=Preset(
            why="Three uptime checks in a row got no answer or an error status, so visitors may "
            "not be able to reach your app. A slow answer still counts as up, and a certificate "
            "or domain close to expiry has its own issue.",
            steps=(
                "Open the app yourself to see what visitors see.",
                "Read what failed in the evidence.",
                "Check the server and the app's logs.",
                "The issue closes by itself once the checks pass again.",
            ),
            false_alarm="A deploy or a restart can trip it for a moment. A host or firewall "
            "blocking SecFlash's server looks the same.",
            refs=(("Gatus, the uptime checker", "https://github.com/TwiN/gatus"),),
        ),
    ),
)
