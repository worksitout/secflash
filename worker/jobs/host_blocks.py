"""What SecFlash does when a host's firewall blocks it: notes the block on the scan (the Scan page
and report then warn that results may be unreliable), and gives the steps, per vendor, to let
this server through for a test. Menu names and plan limits are from the vendors' own docs (URLs
next to each); plan-dependent features are hedged in the text, since plans change.
Uses: core.host_block, worker.jobs.base. Used by: worker.jobs (load_test, waf_present, headers).
"""

from app.db import utcnow
from core.host_block import CHALLENGE, GENERIC, RATE_LIMIT, HostBlock
from worker.jobs.base import JobContext


def note_block(ctx: JobContext, block: HostBlock, check: str) -> None:
    """Keep the first host block seen in this scan on scan.summary["host_blocked"]."""
    if ctx.scan is None:
        return
    summary = dict(ctx.scan.summary or {})
    if "host_blocked" in summary:
        return
    summary["host_blocked"] = {**block.as_dict(), "check": check, "at": utcnow().isoformat()}
    ctx.scan.summary = summary
    ctx.db.flush()


# Vercel: DDoS mitigation runs before any WAF rule, so only a System Bypass rule skips it.
# https://vercel.com/docs/vercel-firewall (rule execution order)
# https://vercel.com/docs/vercel-firewall/vercel-waf/system-bypass-rules (Pro 25, Enterprise 100)
# https://vercel.com/docs/vercel-firewall/vercel-waf/custom-rules (Add New... > Rule, Bypass)
# https://vercel.com/kb/guide/how-to-effectively-load-test-your-vercel-application
_VERCEL = (
    "To measure capacity, let this SecFlash server's public IP address through for the test, "
    "then remove the exception.\n"
    "1. Vercel Pro or Enterprise: open the project, then Firewall, then Add New > System Bypass. "
    "Enter the server's IP address and the domain (or * for all of the project's domains), then "
    "Create System Bypass. This skips Vercel's automatic DDoS mitigation for that address only. "
    "On the Hobby plan System Bypass rules aren't available, so the automatic mitigation can't "
    "be lifted for one address.\n"
    "2. If your own WAF custom rules challenge or deny traffic, also add a custom rule for the "
    "same IP with the Bypass action (Firewall, then Configure, then Add New... > Rule), save it "
    "and publish it with Review Changes.\n"
    "3. Turn Attack Mode off for the test: System Bypass rules don't skip it.\n"
    "4. Or load test a preview or staging deployment instead of production. Preview deployments "
    "may have Deployment Protection on, which blocks the test unless you set up Protection "
    "Bypass for Automation.\n"
    "Vercel asks you to coordinate large tests first; see its guide "
    "https://vercel.com/kb/guide/how-to-effectively-load-test-your-vercel-application"
)

# Cloudflare: a custom rule with the Skip action, or an IP Access rule with Allow.
# https://developers.cloudflare.com/waf/custom-rules/skip/ (Bot Fight Mode can't be skipped)
# https://developers.cloudflare.com/waf/tools/ip-access-rules/ (all plans)
_CLOUDFLARE = (
    "To measure capacity, let this SecFlash server's public IP address through for the test, "
    "then remove the exception.\n"
    "1. In the Cloudflare dashboard, open Security rules, then Create rule > Custom rules. Match "
    "the IP source address of this server, choose the Skip action and tick what it skips (the "
    "remaining custom rules, rate limiting rules, managed rules and Super Bot Fight Mode). Put the "
    "rule first in the list.\n"
    "2. Or add an IP Access rule with the Allow action for the address.\n"
    "3. Bot Fight Mode (the bot protection on the Free plan) can't be skipped by a rule, so turn "
    "it off for the test if it is on.\n"
    "4. Or load test a staging copy that isn't behind the same protection."
)

# AWS WAF: rules are evaluated in priority order; an Allow rule ends the evaluation.
# https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-action.html
_AWS = (
    "To measure capacity, let this SecFlash server's public IP address through for the test, "
    "then remove the exception: in AWS WAF, add the address to an IP set and add a rule to the "
    "web ACL that allows that IP set, with a higher priority (lower number) than the rules that "
    "blocked the test. Or load test a staging copy that isn't behind the same web ACL."
)

_GENERIC = (
    "To measure capacity, ask your host or firewall provider how to let one IP address through "
    "for a short test (often called an allow rule, a bypass rule or a trusted IP), add this "
    "SecFlash server's public IP address, run the load test, then remove the exception. Or load "
    "test a staging copy that isn't behind the same protection."
)

_STEPS = {"Vercel": _VERCEL, "Cloudflare": _CLOUDFLARE, "AWS WAF": _AWS}


def allow_steps(vendor: str) -> str:
    """How to let this server through the vendor's firewall for a test."""
    return _STEPS.get(vendor, _GENERIC)


def who(block: HostBlock) -> str:
    """'Vercel's firewall', or 'The site' for a plain 429 that names no vendor."""
    return "The site" if block.vendor == GENERIC else f"{block.vendor}'s firewall"


def what(block: HostBlock) -> str:
    """Plain words for the kind of block."""
    if block.kind == RATE_LIMIT:
        return "a rate limit (429 Too Many Requests)"
    if block.kind == CHALLENGE:
        return "a bot check (challenge page) only a real browser can pass"
    return "an access denied page"
