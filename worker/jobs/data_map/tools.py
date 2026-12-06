"""The tools the data map can read: one entry per tool, with the page its format was read from.
Adding a tool is one entry here plus sample requests under its id in
tests/fixtures/data_map/samples.json that it
must decode exactly. A field we could not find in the vendor's own docs or official code is left
out; the generic search still looks at every request.
Uses: worker.jobs.data_map (decode, kinds). Used by: worker.jobs.data_map (analyse, build), tests.
"""

from worker.jobs.data_map.decode import Tool
from worker.jobs.data_map.kinds import EMAIL, NAME, PAGE_ADDRESS, PHONE, USER_ID, VISITOR_ID

TOOLS: tuple[Tool, ...] = (
    Tool(
        id="ga4",
        name="Google Analytics 4",
        category="analytics",
        # Google documents gcs (it carries ad_storage and analytics_storage) but not the browser
        # request itself: cid, uid and dl are the Measurement Protocol's long-standing names.
        docs="https://developers.google.com/tag-platform/security/concepts/consent-mode",
        scripts=("www.googletagmanager.com/gtag/js",),
        requests=("*.google-analytics.com/g/collect", "analytics.google.com/g/collect"),
        query={"cid": VISITOR_ID, "uid": USER_ID, "dl": PAGE_ADDRESS},
        google_consent="gcs",
    ),
    Tool(
        id="gtm",
        name="Google Tag Manager",
        category="tag-manager",
        docs="https://developers.google.com/tag-platform/tag-manager/web",
        scripts=("www.googletagmanager.com/gtm.js",),
    ),
    Tool(
        id="meta_pixel",
        name="Meta Pixel",
        category="ad",
        docs="https://developers.facebook.com/docs/meta-pixel/advanced/advanced-matching",
        scripts=("connect.facebook.net/",),
        requests=("www.facebook.com/tr",),
        query={
            "ud[em]": EMAIL,
            "ud[ph]": PHONE,
            "ud[fn]": NAME,
            "ud[ln]": NAME,
            "ud[external_id]": USER_ID,
        },
    ),
    Tool(
        id="posthog",
        name="PostHog",
        category="analytics",
        # The data= Base64 form body and the gzip body are in posthog-js (request.ts).
        docs="https://posthog.com/docs/api/capture",
        requests=(
            "*.i.posthog.com/i/v0/e",
            "*.i.posthog.com/e",
            "*.i.posthog.com/batch",
            "*.posthog.com/i/v0/e",
            "*.posthog.com/e",
            "*.posthog.com/batch",
        ),
        json={
            "distinct_id": VISITOR_ID,
            "properties.distinct_id": VISITOR_ID,
            "properties.$current_url": PAGE_ADDRESS,
            "batch.distinct_id": VISITOR_ID,
            "batch.properties.distinct_id": VISITOR_ID,
            "batch.properties.$current_url": PAGE_ADDRESS,
        },
        people=("properties.$set", "batch.properties.$set"),
    ),
    Tool(
        id="segment",
        name="Segment",
        category="analytics",
        # The one-letter paths (/v1/t, /i, /p, /b) are in Segment's analytics-next.
        docs="https://www.twilio.com/docs/segment/connections/spec/common",
        scripts=("cdn.segment.com/analytics.js/",),
        requests=("api.segment.io/v1/",),
        json={
            "anonymousId": VISITOR_ID,
            "userId": USER_ID,
            "context.page.url": PAGE_ADDRESS,
            "properties.url": PAGE_ADDRESS,
            "batch.anonymousId": VISITOR_ID,
            "batch.userId": USER_ID,
            "batch.context.page.url": PAGE_ADDRESS,
            "batch.properties.url": PAGE_ADDRESS,
        },
        people=("traits", "batch.traits"),
    ),
    Tool(
        id="mixpanel",
        name="Mixpanel",
        category="analytics",
        # api-js.mixpanel.com and the data= Base64 body are in mixpanel-js.
        docs="https://docs.mixpanel.com/docs/data-structure/property-reference/default-properties",
        requests=(
            "api.mixpanel.com/",
            "api-js.mixpanel.com/",
            "api-eu.mixpanel.com/",
            "api-in.mixpanel.com/",
        ),
        json={
            "properties.distinct_id": VISITOR_ID,
            "properties.$device_id": VISITOR_ID,
            "properties.$user_id": USER_ID,
            "properties.$current_url": PAGE_ADDRESS,
            "$distinct_id": VISITOR_ID,
        },
        people=("$set",),
    ),
    Tool(
        id="amplitude",
        name="Amplitude",
        category="analytics",
        docs="https://amplitude.com/docs/apis/analytics/http-v2",
        requests=(
            "api2.amplitude.com/2/httpapi",
            "api2.amplitude.com/batch",
            "api.eu.amplitude.com/2/httpapi",
            "api.eu.amplitude.com/batch",
        ),
        json={
            "events.device_id": VISITOR_ID,
            "events.user_id": USER_ID,
            "events.event_properties.[Amplitude] Page URL": PAGE_ADDRESS,
            "events.event_properties.[Amplitude] Page Location": PAGE_ADDRESS,
        },
        people=("events.user_properties",),
    ),
    # The four below publish no request format: they are named as senders and receivers, and
    # what they carry is left to the known-value search and the generic look.
    Tool(
        id="hotjar",
        name="Hotjar",
        category="analytics",
        docs="https://help.hotjar.com/hc/en-us/articles/36820026388881-Content-Security-Policies",
        scripts=("static.hotjar.com/", "script.hotjar.com/"),
    ),
    Tool(
        id="intercom",
        name="Intercom",
        category="customer-success",
        docs="https://www.intercom.com/help/en/articles/3894-using-intercom-with-content-security-policy",
        scripts=("widget.intercom.io/", "js.intercomcdn.com/"),
        requests=(
            "api-iam.intercom.io/",
            "api-iam.eu.intercom.io/",
            "api-iam.au.intercom.io/",
        ),
    ),
    Tool(
        id="tiktok_pixel",
        name="TikTok Pixel",
        category="ad",
        docs="https://ads.tiktok.com/help/article/advanced-matching-web",
        scripts=("analytics.tiktok.com/i18n/pixel/",),
        requests=("analytics.tiktok.com/",),
    ),
    Tool(
        id="linkedin_insight",
        name="LinkedIn Insight Tag",
        category="ad",
        docs="https://www.linkedin.com/help/lms/answer/a415868",
        scripts=("snap.licdn.com/li.lms-analytics/",),
        requests=("px.ads.linkedin.com/",),
    ),
)
