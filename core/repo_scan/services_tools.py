"""Repo scan catalogue data: email, analytics, error tracking, CDN, storage, AI, queues. Our own
list, written from each service's own docs (the link in each entry). Adding a service is one entry.

Uses: core.repo_scan.signals. Used by: core.repo_scan.catalogue.
"""

from core.repo_scan.signals import Service, Signals

TOOLS: tuple[Service, ...] = (
    # --- Email --------------------------------------------------------------------------------
    Service(
        "resend", "Resend", "email", "https://resend.com/docs/sdks",
        Signals(
            npm=("resend",),
            pypi=("resend",),
            go=("github.com/resend/resend-go",),
            env=("RESEND_API_KEY",),
        ),
    ),
    Service(
        "sendgrid", "SendGrid", "email",
        "https://www.twilio.com/docs/sendgrid/for-developers/sending-email/libraries",
        Signals(
            npm=("@sendgrid/*",),
            pypi=("sendgrid",),
            go=("github.com/sendgrid/sendgrid-go",),
            env=("SENDGRID_*",),
        ),
    ),
    Service(
        "postmark", "Postmark", "email",
        "https://postmarkapp.com/developer/integration/official-libraries",
        Signals(
            npm=("postmark",),
            pypi=("postmarker",),
            env=("POSTMARK_*",),
        ),
    ),
    Service(
        "mailgun", "Mailgun", "email",
        "https://documentation.mailgun.com/docs/mailgun/sdk/introduction/",
        Signals(
            npm=("mailgun.js",),
            go=("github.com/mailgun/mailgun-go",),
            env=("MAILGUN_*",),
        ),
    ),
    Service(
        "ses", "Amazon SES", "email",
        "https://docs.aws.amazon.com/ses/latest/dg/send-email-api.html",
        Signals(
            npm=("@aws-sdk/client-ses", "@aws-sdk/client-sesv2"),
            go=(
                "github.com/aws/aws-sdk-go-v2/service/ses",
                "github.com/aws/aws-sdk-go-v2/service/sesv2",
            ),
            terraform=("aws_ses", "aws_sesv2"),
        ),
    ),
    # --- Analytics ----------------------------------------------------------------------------
    Service(
        "posthog", "PostHog", "analytics", "https://posthog.com/docs/libraries",
        Signals(
            npm=("posthog-js", "posthog-node"),
            pypi=("posthog",),
            go=("github.com/posthog/posthog-go",),
            env=("POSTHOG_*",),
        ),
    ),
    Service(
        "plausible", "Plausible", "analytics", "https://plausible.io/docs",
        Signals(
            npm=("next-plausible", "plausible-tracker"),
            env=("PLAUSIBLE_*",),
            images=("plausible/analytics", "plausible/community-edition"),
        ),
    ),
    Service(
        "google_analytics", "Google Analytics", "analytics",
        "https://developers.google.com/analytics/devguides/collection/ga4",
        Signals(
            npm=("react-ga4",),
            env=("GA_MEASUREMENT_ID", "GA_TRACKING_ID", "GOOGLE_ANALYTICS_ID"),
        ),
    ),
    Service(
        "mixpanel", "Mixpanel", "analytics", "https://docs.mixpanel.com/docs/tracking-methods/sdks",
        Signals(
            npm=("mixpanel", "mixpanel-browser"),
            pypi=("mixpanel",),
            env=("MIXPANEL_*",),
        ),
    ),
    # --- Error tracking -----------------------------------------------------------------------
    Service(
        "sentry", "Sentry", "error_tracking", "https://docs.sentry.io/platforms/",
        Signals(
            npm=("@sentry/*",),
            pypi=("sentry-sdk",),
            go=("github.com/getsentry/sentry-go",),
            env=("SENTRY_*",),
            actions=("getsentry/*",),
            terraform=("sentry",),
        ),
    ),
    Service(
        "bugsnag", "Bugsnag", "error_tracking", "https://docs.bugsnag.com/platforms/",
        Signals(
            npm=("@bugsnag/*",),
            pypi=("bugsnag",),
            go=("github.com/bugsnag/bugsnag-go",),
            env=("BUGSNAG_*",),
        ),
    ),
    Service(
        "rollbar", "Rollbar", "error_tracking", "https://docs.rollbar.com/docs/getting-started",
        Signals(
            npm=("rollbar", "@rollbar/*"),
            pypi=("rollbar",),
            go=("github.com/rollbar/rollbar-go",),
            env=("ROLLBAR_*",),
        ),
    ),
    Service(
        "datadog", "Datadog", "error_tracking",
        "https://docs.datadoghq.com/tracing/trace_collection/",
        Signals(
            npm=("dd-trace", "@datadog/*"),
            pypi=("ddtrace", "datadog"),
            go=("github.com/datadog/dd-trace-go", "gopkg.in/datadog/dd-trace-go.v1"),
            env=("DD_API_KEY", "DATADOG_*"),
            images=("datadog/agent",),
            terraform=("datadog",),
        ),
    ),
    Service(
        "glitchtip", "GlitchTip", "error_tracking", "https://glitchtip.com/documentation/install",
        Signals(
            env=("GLITCHTIP_*",),
            images=("glitchtip/glitchtip",),
        ),
    ),
    # --- CDN or WAF ---------------------------------------------------------------------------
    Service(
        "cloudflare", "Cloudflare", "cdn_waf",
        "https://developers.cloudflare.com/workers/wrangler/configuration/",
        Signals(
            npm=("cloudflare", "wrangler", "@cloudflare/*"),
            pypi=("cloudflare",),
            go=("github.com/cloudflare/cloudflare-go",),
            files=("wrangler.toml", "wrangler.json", "wrangler.jsonc"),
            env=("CLOUDFLARE_*", "CF_API_TOKEN"),
            images=("cloudflare/cloudflared",),
            actions=("cloudflare/*",),
            terraform=("cloudflare",),
        ),
        integration="cloudflare",
    ),
    Service(
        "fastly", "Fastly", "cdn_waf", "https://www.fastly.com/documentation/reference/api/",
        Signals(
            npm=("fastly", "@fastly/*"),
            pypi=("fastly",),
            go=("github.com/fastly/go-fastly",),
            env=("FASTLY_*",),
            terraform=("fastly",),
        ),
    ),
    Service(
        "cloudfront", "Amazon CloudFront", "cdn_waf",
        "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/",
        Signals(
            npm=("@aws-sdk/client-cloudfront",),
            env=("CLOUDFRONT_*",),
            terraform=("aws_cloudfront",),
        ),
    ),
    # --- Storage ------------------------------------------------------------------------------
    Service(
        "s3", "Amazon S3", "storage", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/",
        Signals(
            npm=("@aws-sdk/client-s3",),
            go=("github.com/aws/aws-sdk-go-v2/service/s3",),
            env=("S3_BUCKET", "AWS_S3_BUCKET", "AWS_BUCKET_NAME"),
            terraform=("aws_s3",),
        ),
    ),
    Service(
        "r2", "Cloudflare R2", "storage", "https://developers.cloudflare.com/r2/",
        Signals(
            env=("R2_*", "CLOUDFLARE_R2_*"),
            terraform=("cloudflare_r2",),
        ),
    ),
    Service(
        "cloudinary", "Cloudinary", "storage", "https://cloudinary.com/documentation",
        Signals(
            npm=("cloudinary", "next-cloudinary"),
            pypi=("cloudinary",),
            go=("github.com/cloudinary/cloudinary-go",),
            env=("CLOUDINARY_*",),
        ),
    ),
    # --- AI -----------------------------------------------------------------------------------
    Service(
        "openai", "OpenAI", "ai", "https://platform.openai.com/docs/libraries",
        Signals(
            npm=("openai", "@ai-sdk/openai"),
            pypi=("openai",),
            go=("github.com/openai/openai-go",),
            env=("OPENAI_API_KEY",),
        ),
    ),
    Service(
        "anthropic", "Anthropic", "ai", "https://docs.anthropic.com/en/api/client-sdks",
        Signals(
            npm=("@anthropic-ai/sdk", "@ai-sdk/anthropic"),
            pypi=("anthropic",),
            go=("github.com/anthropics/anthropic-sdk-go",),
            env=("ANTHROPIC_API_KEY",),
        ),
    ),
    Service(
        "gemini", "Google Gemini", "ai", "https://ai.google.dev/gemini-api/docs/libraries",
        Signals(
            npm=("@google/genai", "@google/generative-ai", "@ai-sdk/google"),
            pypi=("google-genai", "google-generativeai"),
            go=("google.golang.org/genai",),
            env=("GEMINI_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"),
        ),
    ),
    Service(
        "openrouter", "OpenRouter", "ai", "https://openrouter.ai/docs",
        Signals(
            npm=("@openrouter/*",),
            env=("OPENROUTER_API_KEY",),
        ),
    ),
    # --- Queue --------------------------------------------------------------------------------
    Service(
        "inngest", "Inngest", "queue", "https://www.inngest.com/docs",
        Signals(
            npm=("inngest",),
            pypi=("inngest",),
            env=("INNGEST_*",),
        ),
    ),
    Service(
        "trigger_dev", "Trigger.dev", "queue", "https://trigger.dev/docs",
        Signals(
            npm=("@trigger.dev/*",),
            env=("TRIGGER_SECRET_KEY", "TRIGGER_API_KEY"),
        ),
    ),
    Service(
        "rabbitmq", "RabbitMQ", "queue", "https://www.rabbitmq.com/client-libraries",
        Signals(
            npm=("amqplib",),
            pypi=("pika", "aio-pika"),
            go=("github.com/rabbitmq/amqp091-go",),
            env=("RABBITMQ_*", "AMQP_URL"),
            images=("rabbitmq",),
        ),
    ),
)  # fmt: skip
