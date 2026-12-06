"""SF codes for the site content watch (SF-DET-600s): signs, seen from outside, that a site was
hijacked or defaced, with our preset text. Each says what the page shows now and what else looks
the same, never that it was an attack. They are issues of their app but not report findings, so
they sit in the Detections group, outside core.codes.GROUPS.
Uses: core.codes.model. Used by: core.codes, worker.jobs.site_watch.findings (by check_id).
"""

from core.codes.model import Code, Preset

DEFACE_REF = (
    "MITRE ATT&CK: External Defacement",
    "https://attack.mitre.org/techniques/T1491/002/",
)
DRIVE_BY_REF = ("MITRE ATT&CK: Drive-by Compromise", "https://attack.mitre.org/techniques/T1189/")
URLHAUS_REF = ("URLhaus, abuse.ch", "https://urlhaus.abuse.ch/")

LOOK_YOURSELF = "Open the page in a private window and look at it yourself."
FILES = "Check the server for files you didn't put there, and when the page's files last changed."
SECRETS = "Change the passwords and keys the app and its hosting account use."
RESTORE = "Restore the site from a backup made before the change."
OURS = 'If the change is yours, press "This change is ours" on the issue.'

SITE_WATCH: tuple[Code, ...] = (
    Code(
        "SF-DET-601",
        "New form sends passwords or card details to another site",
        ("sitewatch.offsite_form",),
        attack=("T1189",),
        preset=Preset(
            why="A page now has a form that asks for a password or card details and sends them "
            "to a host that isn't the app's. This is how a planted phishing or skimming form "
            "works: the page still looks like yours.",
            steps=(LOOK_YOURSELF, FILES, SECRETS, RESTORE, OURS),
            false_alarm="A new sign-in or payment provider that posts to its own host.",
            refs=(DRIVE_BY_REF,),
        ),
    ),
    Code(
        "SF-DET-602",
        "New form asks for a password or card details",
        ("sitewatch.new_form",),
        attack=("T1189",),
        preset=Preset(
            why="A watched page now has a form that asks for a password or card details, and no "
            "watched page of this app had one before. It posts to the app's own address.",
            steps=(LOOK_YOURSELF, "Check where the form's data ends up on the server.", OURS),
            false_alarm="A login or checkout you added.",
            refs=(DRIVE_BY_REF,),
        ),
    ),
    Code(
        "SF-DET-603",
        "Script from a host never seen on this site",
        ("sitewatch.new_script_host",),
        attack=("T1189",),
        preset=Preset(
            why="A watched page loads a script from a host no look and no scan saw on this site "
            "before. A script someone slipped in can read everything visitors type.",
            steps=(
                "Check you (or a plugin you installed) added this script.",
                "If so, mark the issue as expected: that host stays quiet.",
                "If not, find what adds it, remove it, and check the server for changed files.",
            ),
            false_alarm="A new tool, tag or plugin you added.",
            refs=(DRIVE_BY_REF,),
        ),
    ),
    Code(
        "SF-DET-604",
        "Page no longer looks like the same site",
        ("sitewatch.not_same_site",),
        attack=("T1491.002",),
        preset=Preset(
            why="Between two looks the page's title changed and most of its text and layout "
            "changed with it. A deploy changes some of a page; all three at once is what a "
            "replaced page looks like.",
            steps=(LOOK_YOURSELF, FILES, SECRETS, RESTORE, OURS),
            false_alarm="A redesign or a new front page with a new title.",
            refs=(DEFACE_REF,),
        ),
    ),
    Code(
        "SF-DET-605",
        "Page sends every visitor to another site",
        ("sitewatch.redirects_away",),
        attack=("T1189",),
        preset=Preset(
            why="The page used to answer at the app's own address and now redirects to a host "
            "that isn't the app's. Visitors who type your address land somewhere else.",
            steps=(
                "Look at the web server's settings and .htaccess for a redirect you didn't add.",
                "Check the site's DNS and the hosting account, and change their passwords.",
                RESTORE,
                OURS,
            ),
            false_alarm="You moved the site to another domain.",
            refs=(DRIVE_BY_REF,),
        ),
    ),
    Code(
        "SF-DET-606",
        'Page says "hacked by" at the top',
        ("sitewatch.defaced",),
        attack=("T1491.002",),
        preset=Preset(
            why='The title or top heading now has words like "hacked by", which weren\'t there '
            "at the last look. Defacers sign the pages they replace this way.",
            steps=(LOOK_YOURSELF, FILES, SECRETS, RESTORE, OURS),
            false_alarm="A post you wrote with those words in its heading.",
            refs=(DEFACE_REF,),
        ),
    ),
    Code(
        "SF-DET-607",
        "Page looks like another brand's sign-in page",
        ("sitewatch.brand_login",),
        attack=("T1491.002",),
        preset=Preset(
            why="The page names a well-known brand (a bank, PayPal, Microsoft, Apple, Google) at "
            "the top, asks for a password and doesn't say your app's name. Phishing kits placed "
            "on a broken-into site look like this.",
            steps=(LOOK_YOURSELF, FILES, SECRETS, RESTORE, OURS),
            false_alarm="A page of yours about that brand that has a login form.",
            refs=(DEFACE_REF,),
        ),
    ),
    Code(
        "SF-DET-608",
        "Page is a full-size frame showing another site",
        ("sitewatch.frame",),
        attack=("T1189",),
        preset=Preset(
            why="The page has almost no content of its own and a frame as large as the window "
            "that loads another site. Visitors see that site under your address.",
            steps=(LOOK_YOURSELF, FILES, RESTORE, OURS),
            false_alarm="Masked domain forwarding you set up yourself.",
            refs=(DRIVE_BY_REF,),
        ),
    ),
    Code(
        "SF-DET-609",
        "Page forwards visitors to another site (meta refresh)",
        ("sitewatch.meta_refresh",),
        attack=("T1189",),
        preset=Preset(
            why="The page now has a refresh tag that sends the browser on to a host that isn't "
            "the app's. It wasn't there at the last look.",
            steps=(LOOK_YOURSELF, FILES, RESTORE, OURS),
            false_alarm="A forward you added yourself.",
            refs=(DRIVE_BY_REF,),
        ),
    ),
    Code(
        "SF-DET-610",
        "Address is on a list of malware addresses",
        ("sitewatch.listed",),
        attack=("T1189",),
        preset=Preset(
            why="The app's host is on a public list of addresses seen serving malware or "
            "phishing pages. Browsers, mail filters and firewalls use such lists to warn "
            "people away, and a site rarely gets there without something being wrong on it.",
            steps=(
                "Look the address up on the list to see which page was reported and when.",
                FILES,
                SECRETS,
                RESTORE,
                "When the site is clean, ask the list to take the address off.",
            ),
            false_alarm="On a host shared with others, the reported page may be someone else's.",
            refs=(URLHAUS_REF,),
        ),
    ),
)
