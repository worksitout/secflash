"""SF-EML codes: spoofing protection (100: SPF, DKIM, DMARC, MTA-STS; 120: what the DMARC
reports show) and the domain (200: expiry and look-alike domains), with our preset text.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import rfc

DNS = ("email_dns",)
DMARC_REPORTS = ("dmarc_reports",)

EMAIL: list[Code] = [
    Code(
        "SF-EML-101",
        "No SPF record",
        ("email.spf_missing",),
        passed="SPF record found",
        sources=DNS,
        preset=Preset(
            why="SPF lists the servers allowed to send mail as your domain. Without it, "
            "receiving servers can't tell your mail from a forgery.",
            steps=(
                "List every service that sends mail as you (your mailbox provider, newsletter "
                "tool, the app itself).",
                "Publish one TXT record at the domain with those, ending in -all.",
            ),
            snippet=Snippet("DNS TXT · @", "v=spf1 include:_spf.google.com -all"),
            examples=(
                Snippet("Google Workspace", "v=spf1 include:_spf.google.com -all"),
                Snippet("Microsoft 365", "v=spf1 include:spf.protection.outlook.com -all"),
                Snippet("Your own mail server", "v=spf1 mx -all"),
            ),
            false_alarm="A domain that never sends mail should still publish v=spf1 -all, so "
            "nobody can send as it either.",
            refs=(rfc(7208, "Sender Policy Framework (SPF)"),),
        ),
    ),
    Code(
        "SF-EML-102",
        "No DMARC record",
        ("email.dmarc_missing",),
        passed="DMARC record found",
        sources=DNS,
        preset=Preset(
            why="DMARC tells receiving servers what to do with mail that fails SPF and DKIM. "
            "Without it, forged mail as your domain usually gets delivered.",
            steps=(
                "Publish a DMARC record at _dmarc with p=none and a report address.",
                "Read the reports for a week or two, then move to p=quarantine and later p=reject.",
            ),
            snippet=Snippet("DNS TXT · _dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@example.com"),
            refs=(rfc(7489, "DMARC"),),
        ),
    ),
    Code(
        "SF-EML-103",
        "DMARC in watch-only mode (p=none)",
        ("email.dmarc_none",),
        passed="DMARC enforced (quarantine or reject)",
        sources=DNS,
        preset=Preset(
            why="With p=none receiving servers report spoofed mail but still deliver it, so "
            "anyone can send email that claims to come from your domain.",
            steps=(
                "Read the DMARC reports for a week and make sure all your real senders pass.",
                "Change p=none to p=quarantine, and later to p=reject.",
            ),
            snippet=Snippet(
                "DNS TXT · _dmarc", "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@example.com"
            ),
            refs=(rfc(7489, "DMARC"),),
        ),
    ),
    Code(
        "SF-EML-104",
        "SPF allows any server (+all)",
        ("email.spf_pass_all",),
        passed="SPF doesn't allow every server",
        sources=DNS,
        preset=Preset(
            why="+all tells receivers that every server on the internet may send as your "
            "domain, which is worse than having no SPF at all.",
            steps=("Replace +all with -all (or ~all while you test).",),
            refs=(rfc(7208, "Sender Policy Framework (SPF)"),),
        ),
    ),
    Code(
        "SF-EML-105",
        "SPF has no ending rule",
        ("email.spf_no_all",),
        passed="SPF ends in -all or ~all",
        sources=DNS,
        preset=Preset(
            why="Without an 'all' rule at the end, SPF never says what to do with servers that "
            "aren't listed, so forged mail isn't flagged.",
            steps=("End the SPF record with -all (strict) or ~all (soft).",),
            refs=(rfc(7208, "Sender Policy Framework (SPF)"),),
        ),
    ),
    Code(
        "SF-EML-106",
        "SPF is neutral (?all)",
        ("email.spf_neutral",),
        sources=DNS,
        preset=Preset(
            why="?all means 'no opinion', so receivers treat forged mail like any other.",
            steps=("Change ?all to ~all, and to -all once DMARC reports look clean.",),
            refs=(rfc(7208, "Sender Policy Framework (SPF)"),),
        ),
    ),
    Code(
        "SF-EML-107",
        "More than one SPF record",
        ("email.spf_multiple",),
        passed="One SPF record",
        sources=DNS,
        preset=Preset(
            why="With two SPF records the check fails for every mail, real ones included.",
            steps=("Merge them into one TXT record that lists all senders.",),
            refs=(rfc(7208, "Sender Policy Framework (SPF)"),),
        ),
    ),
    Code(
        "SF-EML-108",
        "SPF needs too many DNS lookups",
        ("email.spf_too_many_lookups",),
        passed="SPF within 10 DNS lookups",
        sources=DNS,
        preset=Preset(
            why="SPF may cost at most 10 DNS lookups. Past that, receivers treat the record as "
            "broken and real mail can fail.",
            steps=(
                "Remove include: entries for services you no longer use.",
                "Replace includes that only hold fixed addresses with ip4:/ip6: entries.",
            ),
            refs=(rfc(7208, "Sender Policy Framework (SPF)"),),
        ),
    ),
    Code(
        "SF-EML-109",
        "No DKIM key found",
        ("email.dkim_not_found",),
        passed="DKIM key found",
        sources=DNS,
        preset=Preset(
            why="DKIM signs your mail so receivers can check it really came from you and wasn't "
            "changed. DMARC needs SPF or DKIM to pass, and DKIM survives forwarding.",
            steps=(
                "Turn on DKIM signing in your mail provider's admin panel.",
                "Publish the TXT record it gives you at <selector>._domainkey.",
            ),
            false_alarm="SecFlash tries the common selector names only. If a sent mail's "
            "DKIM-Signature header shows another one (its s= value), add it in the app's settings.",
            refs=(rfc(6376, "DKIM signatures"),),
        ),
    ),
    Code(
        "SF-EML-110",
        "DMARC sends no reports",
        ("email.dmarc_no_rua",),
        passed="DMARC reports go to an address",
        sources=DNS,
        preset=Preset(
            why="Without a rua address you never see who sends mail as your domain, so you "
            "can't safely move to p=reject.",
            steps=("Add rua=mailto:an-address-you-read to the DMARC record.",),
            refs=(rfc(7489, "DMARC"),),
        ),
    ),
    Code(
        "SF-EML-111",
        "No MTA-STS",
        ("email.mta_sts_missing",),
        passed="MTA-STS set up",
        sources=DNS,
        preset=Preset(
            why="Mail servers encrypt mail to you only if both sides agree, and an attacker on the "
            "path can quietly strip that offer so mail arrives in plain text. MTA-STS tells "
            "senders your servers always use TLS, so they refuse the downgrade.",
            steps=(
                "Publish a policy file at https://mta-sts.<your domain>/.well-known/mta-sts.txt "
                "listing your MX hosts, starting with mode: testing.",
                "Add the _mta-sts TXT record; change its id whenever the policy changes.",
                "Add a TLS-RPT record to get reports, and switch to mode: enforce once they look "
                "clean.",
            ),
            examples=(
                Snippet("DNS TXT · _mta-sts", "v=STSv1; id=20261030"),
                Snippet(
                    "mta-sts.txt",
                    "version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 604800",
                ),
                Snippet("DNS TXT · _smtp._tls", "v=TLSRPTv1; rua=mailto:tls-reports@example.com"),
            ),
            false_alarm="Low risk for small sites: it guards against an attacker between mail "
            "servers, not against spoofing. A domain that receives no mail doesn't need it.",
            refs=(rfc(8461, "SMTP MTA Strict Transport Security"), rfc(8460, "SMTP TLS Reporting")),
        ),
    ),
    # 120 DMARC reports: what the mail providers' aggregate reports show (worker.jobs.dmarc).
    Code(
        "SF-EML-121",
        "Unknown servers send mail as your domain",
        ("email.dmarc_report_unknown_sender",),
        passed="No unknown servers in the DMARC reports",
        sources=DMARC_REPORTS,
        preset=Preset(
            why="Mail providers report servers that send mail claiming to be from your domain. "
            "These ones aren't a service you use and fail SPF and DKIM: likely someone faking your "
            "address, for phishing or spam.",
            steps=(
                "Look at the senders in the evidence. If one is a service you do use, set up SPF "
                "or DKIM for it so its mail passes.",
                "For the rest, make sure DMARC is at p=quarantine or p=reject, so that mail is "
                "kept out of inboxes.",
            ),
            false_alarm="A server that forwards your mail (a forwarding address, an old mailing "
            "list) can show up here. Its messages are your own mail, sent on.",
            refs=(rfc(7489, "DMARC"),),
        ),
    ),
    Code(
        "SF-EML-122",
        "A service you use fails DMARC",
        ("email.dmarc_report_service_fails",),
        passed="Every known service passes DMARC",
        sources=DMARC_REPORTS,
        preset=Preset(
            why="Mail this service sends as your domain fails both SPF and DKIM alignment. With "
            "p=quarantine or p=reject that mail lands in spam or is refused.",
            steps=(
                "Turn on DKIM signing with your own domain in the service's settings, and publish "
                "the record it gives you.",
                "Or add the service to your SPF record and set its bounce (return-path) domain to "
                "one of yours.",
            ),
            refs=(rfc(7489, "DMARC"), rfc(6376, "DKIM signatures")),
        ),
    ),
    Code(
        "SF-EML-123",
        "A service signs mail with its own DKIM key",
        ("email.dmarc_report_dkim_unaligned",),
        passed="Known services sign with your domain",
        sources=DMARC_REPORTS,
        preset=Preset(
            why="The service signs your mail with its own domain, so DKIM doesn't count for "
            "DMARC. The mail passes on SPF alone, and fails once it is forwarded.",
            steps=(
                "Set up a custom or authenticated sending domain in the service's settings.",
                "Publish the DKIM records it gives you, then check the next reports.",
            ),
            refs=(rfc(6376, "DKIM signatures"),),
        ),
    ),
    Code("SF-EML-199", "Other email finding", ("email.",), catch_all=True),
    # 200 Domain
    Code(
        "SF-EML-201",
        "Domain expires soon",
        ("domain.expiring",),
        passed="Domain not close to expiry",
        sources=("tls",),
        preset=Preset(
            why="When a domain expires the site and mail stop working, and someone else can "
            "register it and receive your mail.",
            steps=(
                "Renew the domain at your registrar now.",
                "Turn on auto-renew and check the card on file is valid.",
            ),
        ),
    ),
    Code(
        "SF-EML-202",
        "Look-alike domains registered",
        ("lookalike.registered", "lookalike.none"),
        attack=("T1583.001",),
        passed="No registered look-alikes",
        sources=("lookalike",),
        preset=Preset(
            why="Domains that look like yours can be used for phishing mail and fake login "
            "pages your visitors trust.",
            steps=(
                "Look at the registered names in the evidence: some may be yours or harmless.",
                "For the ones with a mail server or a copy of your site, report them to the "
                "registrar's abuse contact.",
                "Consider registering the closest look-alikes yourself.",
            ),
        ),
    ),
    Code("SF-EML-299", "Other domain finding", ("domain.", "lookalike."), catch_all=True),
]
