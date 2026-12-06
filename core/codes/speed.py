"""SF-SPD codes: performance (100, core.codes.speed_perf), accessibility (200, speed_a11y), best
practices (300, speed_practices), and here real visitors (400) and capacity (500). Audits without
their own code fall into the subgroup's x99 catch-all.
Uses: core.codes.model, speed_perf, speed_a11y, speed_practices. Used by: core.codes.
"""

from core.codes.model import Code, Preset
from core.codes.speed_a11y import SPEED_A11Y
from core.codes.speed_perf import SPEED_PERF
from core.codes.speed_practices import SPEED_PRACTICES

SPEED: list[Code] = [
    *SPEED_PERF,
    *SPEED_A11Y,
    *SPEED_PRACTICES,
    # 400 Real visitors (CrUX)
    Code(
        "SF-SPD-401",
        "Real visitors: slow largest content",
        ("crux.largest_contentful_paint",),
        preset=Preset(
            why="This is what real Chrome visitors saw over the last 28 days, not a lab test. "
            "Google uses these numbers in search ranking.",
            steps=(
                "Fix the lab findings for largest content first (SF-SPD-104, SF-SPD-113).",
                "Real-visitor numbers follow within a few weeks of the fix.",
            ),
        ),
    ),
    Code(
        "SF-SPD-402",
        "Real visitors: slow to respond",
        ("crux.interaction_to_next_paint",),
        preset=Preset(
            why="Interaction to Next Paint measures how long the page takes to react to taps and "
            "clicks for real visitors. Over 200 ms feels sluggish.",
            steps=(
                "Break up long tasks in the scripts that run on click.",
                "Delay or drop heavy third-party scripts (SF-SPD-129).",
            ),
            refs=(("web.dev: Optimize INP", "https://web.dev/articles/optimize-inp"),),
        ),
    ),
    Code(
        "SF-SPD-403",
        "Real visitors: layout shifts",
        ("crux.cumulative_layout_shift",),
        preset=Preset(
            why="Real Chrome visitors saw content jump around over the last 28 days. "
            "Real-visitor CLS counts the whole visit, including shifts while scrolling, so it "
            "is often worse than the lab test. 0.1 or less is good.",
            steps=(
                "Fix the lab layout-shift findings first (SF-SPD-102, SF-SPD-132).",
                "Look for shifts after load: lazy content without reserved space, late banners, "
                "cookie notices that push content down.",
                "Real-visitor numbers follow within a few weeks of the fix.",
            ),
            refs=(
                (
                    "web.dev: Optimize Cumulative Layout Shift",
                    "https://web.dev/articles/optimize-cls",
                ),
                ("web.dev: Cumulative Layout Shift", "https://web.dev/articles/cls"),
            ),
        ),
    ),
    Code("SF-SPD-499", "Other real-visitor number", ("crux.",), catch_all=True),
    # 500 Capacity (load test)
    Code(
        "SF-SPD-501",
        "Host firewall blocked the load test",
        ("load.blocked_by_host",),
        preset=Preset(
            why="A load test from one machine looks like an attack to any platform firewall. "
            "Your DDoS protection works, but capacity wasn't measured.",
            steps=(
                "Let this SecFlash server's public IP through the firewall for the test, run it, "
                "then remove the exception. Vercel (Pro or Enterprise): Firewall, Add New > "
                "System Bypass for the IP, and Attack Mode off during the test. Cloudflare: a "
                "custom rule with the Skip action for the IP, or an IP Access rule with Allow. "
                "Other hosts: ask for an allow or bypass rule for one IP.",
                "Or load test a staging copy that isn't behind the same protection.",
            ),
        ),
    ),
    Code(
        "SF-SPD-502",
        "Slow or failing under load",
        ("load.slow_or_errors",),
        passed="Held up under the load test",
        sources=("load_test",),
        preset=Preset(
            why="Under the test's traffic the site answered slowly or with errors. A launch, a "
            "newsletter or a busy day can bring that much traffic for real.",
            steps=(
                "Look at the response times and error rate in the evidence to see where it breaks.",
                "Cache what is the same for everyone and check slow database queries.",
                "Re-run the load test after each change.",
            ),
        ),
    ),
    Code("SF-SPD-599", "Other load test finding", ("load.",), catch_all=True),
]
