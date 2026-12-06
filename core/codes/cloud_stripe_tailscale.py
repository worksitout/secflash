"""SF codes for the Stripe and Tailscale account checks, with our preset text. Like the other newer
hosting checks they sit below 100, ten per provider: Stripe 081 to 083, Tailscale 091 to 095.
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset

MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
CRYPTO = ("A04",)  # OWASP Top 10:2025 Cryptographic Failures
ACCESS = ("A01",)  # OWASP Top 10:2025 Broken Access Control
AUTH = ("A07",)  # OWASP Top 10:2025 Authentication Failures
CLEARTEXT = 319  # CWE: cleartext transmission of sensitive information
ACCESS_CONTROL = 284  # CWE: improper access control
EXPIRED_KEY = 324  # CWE: use of a key past its expiration date

_RECHECK = "Run the check on the Cloud page to confirm."

STRIPE_WEBHOOKS_REF = ("Stripe: webhooks", "https://docs.stripe.com/webhooks")
STRIPE_MODES_REF = ("Stripe: test and live modes", "https://docs.stripe.com/keys")
TS_EXPIRY_REF = (
    "Tailscale: key expiry",
    "https://tailscale.com/docs/features/access-control/key-expiry",
)
TS_AUTH_KEYS_REF = (
    "Tailscale: auth keys",
    "https://tailscale.com/docs/features/access-control/auth-keys",
)
TS_POLICY_REF = (
    "Tailscale: policy file syntax",
    "https://tailscale.com/docs/reference/syntax/policy-file",
)

STRIPE: tuple[Code, ...] = (
    Code(
        "SF-CLD-081",
        "Stripe webhook receives every event",
        ("cloud.stripe.all_events.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="The endpoint is set to all events, so Stripe sends it customer, payout and "
            "account events your app never handles. More of your payment data travels and "
            "sits in your logs, and a mistake in the handler has more to act on.",
            steps=(
                "In Stripe, open Developers (Workbench), Webhooks, and the endpoint.",
                "Edit the events and pick only the ones your code handles, for example "
                "checkout.session.completed.",
                _RECHECK,
            ),
            false_alarm="A tool that mirrors everything (an accounting sync, a data "
            "warehouse) needs all events: mark it as expected.",
            refs=(STRIPE_WEBHOOKS_REF,),
        ),
    ),
    Code(
        "SF-CLD-082",
        "Stripe webhook is sent over plain HTTP",
        ("cloud.stripe.plain_http.",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="The endpoint's address starts with http://, so payment events travel "
            "unencrypted and anyone on the way can read or change them. Stripe only allows "
            "this in test mode.",
            steps=(
                "In Stripe, open Developers (Workbench), Webhooks, and the endpoint.",
                "Change the address to https://.",
            ),
            false_alarm="A test endpoint on a tunnel to your own computer is harmless: mark it "
            "as expected.",
            refs=(STRIPE_WEBHOOKS_REF,),
        ),
    ),
    Code(
        "SF-CLD-083",
        "Stripe test-mode webhook sends to an app in SecFlash",
        ("cloud.stripe.test_to_app.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="A test-mode endpoint sends test events, such as fake payments, to an address "
            "of an app SecFlash checks. If that app also takes test-mode signatures, a fake "
            "payment can mark a real order as paid.",
            steps=(
                "Point the test-mode endpoint at a staging address instead.",
                "Check that the live app verifies each event with its live signing secret only.",
            ),
            false_alarm="If that app is your staging app, mark it as expected.",
            refs=(STRIPE_MODES_REF, STRIPE_WEBHOOKS_REF),
        ),
    ),
)

TAILSCALE: tuple[Code, ...] = (
    Code(
        "SF-CLD-091",
        "Tailscale device key never expires",
        ("cloud.tailscale.key_expiry_off.",),
        owasp=AUTH,
        preset=Preset(
            why="Key expiry is off for this device, so it never has to log in again. If the "
            "device or a copy of its state is stolen, it stays in the tailnet until someone "
            "removes it.",
            steps=(
                "In Tailscale, open Machines and the device's menu.",
                "Choose Enable key expiry. Servers you can't log in again by hand can keep it "
                "off: tag them and limit what the tag can reach.",
            ),
            false_alarm="Tailscale itself suggests turning it off for servers. If this is one, "
            "mark it as expected.",
            refs=(TS_EXPIRY_REF,),
        ),
    ),
    Code(
        "SF-CLD-092",
        "Tailscale device hasn't been seen for 60 days",
        ("cloud.tailscale.stale_device.",),
        owasp=ACCESS,
        preset=Preset(
            why="The device hasn't connected for two months but is still in the tailnet with "
            "its access. An old laptop or a deleted server that turns up again gets straight "
            "back in.",
            steps=(
                "In Tailscale, open Machines and find the device.",
                "If it's gone, choose Remove.",
            ),
            false_alarm="A machine that is only switched on now and then: mark it as expected.",
            refs=(TS_EXPIRY_REF,),
        ),
    ),
    Code(
        "SF-CLD-093",
        "Tailscale device key has expired",
        ("cloud.tailscale.key_expired.",),
        owasp=AUTH,
        cwe=(EXPIRED_KEY,),
        preset=Preset(
            why="The device's key has expired, so it can't reach the tailnet until someone "
            "logs it in again. A device left like this is usually forgotten, and still listed.",
            steps=(
                "If you still use it, log it in again (tailscale up).",
                "If not, remove it from the Machines page.",
            ),
            false_alarm="If you let it expire on purpose and will log it in later, mark it as "
            "expected.",
            refs=(TS_EXPIRY_REF,),
        ),
    ),
    Code(
        "SF-CLD-094",
        "Tailscale policy lets every device reach every port",
        ("cloud.tailscale.allow_all",),
        attack=("T1021",),
        owasp=ACCESS,
        cwe=(ACCESS_CONTROL,),
        preset=Preset(
            why="The access policy has the allow-all rule a new tailnet starts with: any "
            "device may reach any port on any other. One compromised laptop or phone then "
            "reaches every server's SSH and database ports.",
            steps=(
                "In Tailscale, open Access controls.",
                "Remove the rule with source * and destination *:* (or the grant from * to * "
                "with ip *).",
                "Add rules per group or tag for the ports each one needs, such as group:admins "
                "to tag:server:22.",
                "Use the policy's tests to check nothing you need breaks, then save.",
            ),
            false_alarm="A tailnet with only your own devices may not need more: mark it as "
            "expected.",
            refs=(TS_POLICY_REF,),
        ),
    ),
    Code(
        "SF-CLD-095",
        "Reusable Tailscale auth key",
        ("cloud.tailscale.reusable_key.",),
        owasp=AUTH,
        preset=Preset(
            why="A reusable auth key can add any number of devices until it expires. If it "
            "leaks from a script, a CI log or a dotfile, anyone can join devices to your "
            "tailnet with it.",
            steps=(
                "In Tailscale, open Settings, Keys.",
                "Revoke the reusable key.",
                "Make one-off keys, or ephemeral and tagged keys for machines that come and go.",
            ),
            false_alarm="Autoscaling machines need one: keep it tagged, short-lived and in a "
            "secret store, and mark it as expected.",
            refs=(TS_AUTH_KEYS_REF,),
        ),
    ),
)
