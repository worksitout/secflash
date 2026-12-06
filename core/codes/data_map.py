"""SF-SEC codes for the visitor data map's flagged flows (505 to 508, privacy and cookies), with
our preset text: personal data to an advertiser, data sent after a no, data sent before any
choice, and an ID inside a page address.
Uses: core.codes.model. Used by: core.codes.site_pages.
"""

from core.codes.model import Code, Preset, Snippet

_GDPR_CONSENT = ("GDPR article 7: consent", "https://gdpr-info.eu/art-7-gdpr/")
_CONSENT_MODE = (
    "Google: consent mode",
    "https://developers.google.com/tag-platform/security/concepts/consent-mode",
)
_GTAG_DEFAULT = Snippet(
    "Google tag",
    "// before the Google tag loads\n"
    "gtag('consent', 'default', {\n"
    "  ad_storage: 'denied', ad_user_data: 'denied',\n"
    "  ad_personalization: 'denied', analytics_storage: 'denied',\n})",
)

DATA_MAP: list[Code] = [
    Code(
        "SF-SEC-505",
        "Personal data sent to an advertising company",
        ("privacy.personal_data_to_advertiser",),
        passed="No personal data seen going to advertising companies",
        sources=("page_visit",),
        preset=Preset(
            why="An email, phone number, name or user ID lets an advertising company match the "
            "visitor to a real person, also when it is hashed: the same email always gives the "
            "same hash. Under the GDPR that needs the visitor's consent first.",
            steps=(
                "Meta Pixel: turn off automatic advanced matching in Events Manager, and take "
                "the user data out of your fbq('init') call.",
                "TikTok and LinkedIn tags: remove the identify call or the matching setting "
                "that passes the email.",
                "Google Tag Manager: open the tag that fires here and remove the user data "
                "variables, or fire it only after marketing consent.",
                "If you do want it: send it only after the visitor agreed, and name it in your "
                "privacy policy.",
            ),
            false_alarm="Fine when the visitor agreed to marketing before it was sent. Check "
            "which consent phase the data map shows it in.",
            refs=(
                _GDPR_CONSENT,
                (
                    "Meta: advanced matching",
                    "https://developers.facebook.com/docs/meta-pixel/advanced/advanced-matching",
                ),
            ),
        ),
    ),
    Code(
        "SF-SEC-506",
        "Data still sent after the visitor said no",
        ("privacy.sent_after_no",),
        passed="Nothing that tracks is sent after a no",
        sources=("page_visit",),
        preset=Preset(
            why="The reject button was clicked and the tag kept sending. A banner that doesn't "
            "stop anything gives visitors a choice that isn't real, which regulators fine.",
            steps=(
                "Consent tool with script blocking (Cookiebot, OneTrust, CookieYes, Complianz): "
                "put this tag in a category the tool blocks until consent.",
                "Google Tag Manager: give the tag a consent requirement, or a trigger that "
                "waits for your consent tool's event.",
                "Google tags: set consent mode's default to denied. With it, Google still gets "
                "pings without cookies; use basic consent mode to send nothing at all.",
                "A tag pasted into the page's HTML loads whatever the banner says: move it "
                "behind the consent tool.",
            ),
            examples=(_GTAG_DEFAULT,),
            false_alarm="A request that only carries the IP address to a service the page needs "
            "(fonts, a CDN, payments) isn't tracking. The data map shows which kinds were sent.",
            refs=(_GDPR_CONSENT, _CONSENT_MODE),
        ),
    ),
    Code(
        "SF-SEC-507",
        "Data sent before any consent choice",
        ("privacy.sent_before_choice",),
        passed="Nothing that tracks is sent before a consent choice",
        sources=("page_visit",),
        preset=Preset(
            why="The tag sends on page load, before the visitor chose anything. Under the GDPR "
            "and ePrivacy rules, tracking needs consent first; silence isn't a yes.",
            steps=(
                "Load analytics and ad tags only after the visitor accepts: most consent tools "
                "can hold scripts back until then.",
                "Google Tag Manager: fire the tag on your consent tool's accept event, not on "
                "All Pages.",
                "Google tags: set consent mode's default to denied before the tag loads.",
                "No banner at all: add one, or use analytics that doesn't follow visitors.",
            ),
            examples=(_GTAG_DEFAULT,),
            false_alarm="Outside the EU and UK the rules differ, and cookieless analytics that "
            "keeps no visitor ID may not need consent.",
            refs=(_GDPR_CONSENT, _CONSENT_MODE),
        ),
    ),
    Code(
        "SF-SEC-508",
        "User ID or email inside a page address sent to a third party",
        ("privacy.id_in_page_address",),
        passed="No page address with an ID or email sent to third parties",
        sources=("page_visit",),
        preset=Preset(
            why="Analytics and ad tags send the page's address with every hit. With a user ID "
            "or an email in it, the company receives that too and can tie the visit to one "
            "person in your system.",
            steps=(
                "Keep IDs and emails out of addresses: /account instead of /account/48213, and "
                "no email in a query string.",
                "Google Analytics 4: set page_location yourself to a cleaned address, or use "
                "its data redaction setting for email and query fields.",
                "PostHog, Segment, Mixpanel, Amplitude: override the page URL property with "
                "the cleaned address before the event is sent.",
                'Add <meta name="referrer" content="strict-origin-when-cross-origin"> so the '
                "Referer header never carries the full address.",
            ),
            false_alarm="A number in an address isn't always a person: product, article and "
            "order-status pages have IDs too. Mark those as expected.",
        ),
        owasp=("A01",),
        cwe=(598,),
    ),
]
