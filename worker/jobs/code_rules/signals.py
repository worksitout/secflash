"""The word lists the route rules read, in one place: which calls cost money or touch private data,
which words show a login check, a payment-signature check or a rate limit, and which route paths
are public on purpose. Every table here is a guess about common code, so each one errs toward
missing a case: a word that could mean a check counts as one. Pure regexes and small helpers.
Uses: re. Used by: worker.jobs.code_rules.routechecks, worker.jobs.code_rules.handlers.
"""

import re

# A login or access check: the common libraries' calls, any name with "auth" in it (but not
# "author"), and helpers named like check/verify/require + user/access/role/token.
AUTH = re.compile(
    r"""(?ix)
      \w*auth(?!or(?!iz|is))\w*
    | \b(?:getUser|getSession|currentUser|validateRequest|validateSession|verifyIdToken|verifyToken
        |verifyJwt|jwtVerify|isLoggedIn|passport|getIronSession|updateSession|getToken)\b
    | \bjwt\.verify\b
    | \b(?:req|request|ctx|c)\.(?:user|session)\b
    | \.state\.user\b | \bsession\.user\b | x-api-key | CRON_SECRET
    | \bget_current_\w+ | \bcurrent_user\b | \b(?:login|jwt)_required\b | \bHTTP(?:Bearer|Basic)\b
    | \bSecurity\( | \bDepends\(\s*\w*(?:user|token|session|admin|owner)\w*
    | \b(?:check|verify|assert|ensure|require|validate|has|can|is)\w*
      (?:user|use|usage|access|permission|admin|owner|role|token|apikey|member|subscri\w*|plan
        |credit\w*|quota|allowed|signedin|loggedin)\w*\b
    """
)

# Words in a `.use(` call or a router setting that show a login check or a limiter is mounted.
MOUNT_AUTH = re.compile(r"(?i)auth(?!or(?!iz|is))|passport|jwt|protect|guard")
MOUNT_ROUTER = re.compile(r"(?i)router|routes")  # a mounted router is a path, not a check
MOUNT_LIMIT = re.compile(r"(?i)rate|limit|throttl|slow")

# A rate limit: the common libraries, a decorator or class by name, or a hand-written 429.
LIMITER = re.compile(
    r"(?i)rate[_-]?limit|ratelimit|throttl|limiter|slowapi|arcjet|upstash|django[_-]?axes|\baxes\b"
    r"|too\s+many\s+(?:requests|attempts|tries)|status\s*[:=(]\s*429\b|\b429\b"
)
# Settings and rule files outside the handlers that can hold a limit for the whole app.
LIMITER_CONFIG_NAMES = re.compile(
    r"(?i)(?:^|/)(?:vercel\.json|vercel\.ts|wrangler\.(?:toml|json|jsonc)|nginx\.conf|caddyfile"
    r"|firewall[\w.-]*\.(?:json|ya?ml)|docker-compose[\w.-]*\.ya?ml|compose\.ya?ml|traefik[\w.-]*"
    r"\.ya?ml|[\w.-]+\.tf)$"
)
LIMITER_CONFIG_WORD = re.compile(
    r"(?i)rate[_-]?limit|limit_req|mitigate|ratelimit|cloudflare_ruleset|http_ratelimit"
)

# Paths that are public on purpose, or that are the login itself.
PUBLIC_PATH = re.compile(
    r"(?i)webhook|/hooks?(?:/|$)|health|ping|/status|callback|login|logout|sign[-_]?in|sign[-_]?up"
    r"|register|/auth(?:/|$)|oauth|csrf|forgot|reset|unsubscribe|contact|waitlist|newsletter"
    r"|subscribe|feedback|/og(?:/|$)|public|/\{nextauth\}"
)
LOGIN_PATH = re.compile(
    r"(?i)(?:^|/)(?:login|log-in|signin|sign-in|sign_in|signup|sign-up|sign_up|register"
    r"|forgot-?password|forgot|reset-?password|password-?reset|recover\w*|otp|magic-?link"
    r"|verify-?(?:code|otp)|send-?(?:code|otp)|two-?factor|2fa|mfa)(?:/|$)"
)
LOGIN_WORDS = re.compile(r"(?i)password|otp|\bcode\b|credential|magic|\bemail\b|token|phone")
# What a JavaScript handler reads from the request. A route that checks the session and reads
# none of this takes no password or code, so there is nothing to guess over and over.
TAKES_INPUT = re.compile(
    r"\bbody\b|\.json\(\s*\)|\.text\(\s*\)|formData|\.form\b|\bpayload\b"
    r"|searchParams|\.query\b|\.params\b|\.headers\b|\bcookies?\b"
)
# Server-action calls that start a login, sign-up, reset or one-time code at Supabase.
LOGIN_ACTION = re.compile(
    r"\b(?:signInWithPassword|signUp|resetPasswordForEmail|signInWithOtp|verifyOtp)\s*\("
)

# Money and private data. Each kind: (what we say, regex over the handler text).
_AI_JS = re.compile(
    r"\.(?:chat\.completions|completions|responses|embeddings|images)\.(?:create|generate)\s*\("
    r"|\bnew\s+(?:OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI|Groq|Mistral|Replicate|Cohere)\b"
    r"|\bgenerateContent(?:Stream)?\s*\(|\breplicate\.run\s*\("
    r"|api\.(?:openai|anthropic|groq|mistral|cohere|elevenlabs|deepseek)\.(?:com|ai)"
    r"|openrouter\.ai/api|generativelanguage\.googleapis\.com"
)
_AI_SDK = re.compile(
    r"\b(?:streamText|generateText|generateObject|streamObject|embedMany|generateImage)\s*\("
)
_AI_SDK_IMPORT = re.compile(r"""from\s+['"](?:ai|@ai-sdk/[\w-]+)['"]""")
_AI_MESSAGES = re.compile(r"\.messages\.(?:create|stream)\s*\(")
_AI_VENDOR = re.compile(r"(?i)anthropic|claude")
_AI_PY = re.compile(
    r"\.chat\.completions\.create\(|\.responses\.create\(|ChatCompletion\.create\("
    r"|\.generate_content\(|\blitellm\.a?completion\("
)
_STRIPE_JS = re.compile(
    r"\bstripe\.(?:refunds|transfers|payouts|customers|subscriptions|invoices|charges|accounts"
    r"|balance|paymentMethods|billingPortal\.sessions)\.\w+\s*\("
)
_STRIPE_PY = re.compile(
    r"\bstripe\.(?:Refund|Transfer|Payout|Customer|Subscription|Invoice|Charge|Account"
    r"|billing_portal\.Session)\.\w+\("
)
_EMAIL_JS = re.compile(
    r"\b(?:resend\.emails\.send|sgMail\.send|sendgrid\.send|\w*[Mm]ailer\.sendMail|sendMail"
    r"|transporter\.sendMail|postmark\w*\.sendEmail|mailgun\.messages\.create|sendEmail)\s*\("
    r"|\bnew\s+SendEmailCommand\b"
)
_EMAIL_PY = re.compile(r"\bsend_mail\(|\.send_message\(|resend\.Emails\.send\(|\bsendgrid\b")
_SERVICE_TOKEN = re.compile(
    r"(?i)service[_-]?role|supabase[_-]?admin|admin[_-]?supabase|supabase[_-]?service"
    r"|createAdminClient|getServiceClient"
)
_WRITE_JS = re.compile(r"\.(?:insert|update|upsert|delete|rpc)\s*\(")
_WRITE_PY = re.compile(r"\.(?:insert|update|upsert|delete|rpc)\(")
# A recipient that is not fixed in the code: `to: email`, `to: body.to`. A literal address or an
# environment variable is a contact form to the owner, which is public on purpose.
_RECIPIENT = re.compile(r"""\bto['"]?\s*[:=]\s*([^,}\n)]+)""", re.IGNORECASE)
_FIXED_RECIPIENT = re.compile(
    r"""^(?:\[?\s*['"`][^$]*['"`]|process\.env|import\.meta\.env|env\.|[A-Z][A-Z0-9_]+\b|os\.)"""
)


def _first(rx: re.Pattern[str], text: str) -> int:
    found = rx.search(text)
    return found.start() if found else -1


def _recipient_from_input(text: str) -> int:
    for m in _RECIPIENT.finditer(text):
        if not _FIXED_RECIPIENT.match(m.group(1).strip()):
            return m.start()
    return -1


def sensitive_calls(text: str, file_text: str, python: bool) -> list[tuple[int, str]]:
    """(offset in text, what we say) for each paid or private call in a handler, in order.
    file_text is the whole file, for what a handler uses but sets up at the top."""
    found: list[tuple[int, str]] = []
    if python:
        at = _first(_AI_PY, text)
        if at < 0 and _AI_MESSAGES.search(text) and _AI_VENDOR.search(file_text):
            at = _first(_AI_MESSAGES, text)
        stripe, mail = _first(_STRIPE_PY, text), _first(_EMAIL_PY, text)
        write = _first(_WRITE_PY, text)
    else:
        at = _first(_AI_JS, text)
        if at < 0 and _AI_SDK_IMPORT.search(file_text):
            at = _first(_AI_SDK, text)
        if at < 0 and _AI_MESSAGES.search(text) and _AI_VENDOR.search(file_text):
            at = _first(_AI_MESSAGES, text)
        stripe, mail = _first(_STRIPE_JS, text), _first(_EMAIL_JS, text)
        write = _first(_WRITE_JS, text)
    if at >= 0:
        found.append((at, "calls an AI service you pay for"))
    if stripe >= 0:
        found.append((stripe, "uses your Stripe secret key on customers or money"))
    if mail >= 0 and _recipient_from_input(text) >= 0:
        found.append((mail, "sends email to an address that comes from the request"))
    if write >= 0 and _SERVICE_TOKEN.search(file_text):
        found.append((write, "writes to the database with the service key"))
    return sorted(found)


# Payment webhooks: which provider a file talks about, and what counts as checking the signature.
WEBHOOK_PATH = re.compile(r"(?i)webhook|/hooks?(?:/|$)|stripe-events|payment-events")
PROVIDERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Stripe", re.compile(r"(?i)stripe")),
    ("Lemon Squeezy", re.compile(r"(?i)lemon[-_ ]?squeezy|lemonsqueezy")),
    ("Paddle", re.compile(r"(?i)paddle")),
)
PAYMENT_EVENT = re.compile(
    r"(?i)stripe-signature|x-signature|paddle-signature|checkout\.session\.completed"
    r"|invoice\.(?:paid|payment_succeeded)|customer\.subscription\.|order_created"
    r"|subscription_(?:created|payment_success)|transaction\.completed|subscription\.activated"
)
SIGNATURE_CHECK = re.compile(
    r"constructEvent(?:Async)?\s*\(|construct_event\s*\(|webhooks\.(?:signature|verify|unwrap"
    r"|unmarshal)|verify_?[hH]eader|createHmac\s*\(|hmac\.(?:new|HMAC|compare_digest)"
    r"|timingSafeEqual|compare_digest|crypto\.subtle\.(?:verify|sign)\b|new\s+Webhook\s*\("
    r"|\bwh\.verify\s*\(|\.unmarshal\s*\("
    r"|\b\w*(?:verify|validate|check|assert)\w*(?:webhook|signature|sig|hmac)\w*\s*\(",
    re.IGNORECASE,
)


def provider_in(text: str) -> str:
    """The payment provider a webhook file names, "" when none."""
    for name, rx in PROVIDERS:
        if rx.search(text):
            return name
    return ""
