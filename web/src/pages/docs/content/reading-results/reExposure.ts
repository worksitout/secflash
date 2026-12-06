// Docs pages for RE exposure: what the score measures and what the checks read (the page the app's
// Exposure page links to with "Read the guides"), and the two guides on protecting a web app and
// mobile and desktop apps from reverse engineering. Facts follow core/scoring.py, core/checks.py,
// lib/scanChecks, components/AddAppDialog and pages/app/ExposurePage.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const RE_EXPOSURE_PAGE: DocPage = {
  id: 're-exposure',
  label: 'RE exposure',
  summary: 'What a reverse engineer gets from your app, and what the score means.',
  keywords:
    'reverse engineering source map obfuscation leak score rea decompile exposure fix plan mobile build apk ipa supabase bucket keys graphql openapi debug',
  blocks: [
    {
      id: 'what',
      title: 'What it measures',
      level: 2,
      paras: [
        'Reverse engineering is working out how an app is built from what it ships. Anything that runs in a browser or on a device can be read, because the device has to run it.',
        'RE exposure measures how much of your app someone can pull out today, and lists what to change so that what they find is worth nothing.',
      ],
    },
    {
      id: 'three-layers',
      title: 'The three layers',
      level: 2,
      defs: [
        [
          'Nothing valuable on the client',
          'Business logic, prices, AI prompts and keys live on your server. The browser shows a screen and calls your API.',
        ],
        [
          'The API is locked',
          'Every endpoint checks login and permissions, and has a [[rate limit]]. A copied client, or a script calling your API directly, gets what a normal user gets.',
        ],
        [
          'Nothing leaks for free',
          'No public [[source map|source maps]], minified code, no debug pages, no extra fields in API responses. This turns a five-minute job into days.',
        ],
      ],
    },
    {
      id: 'what-it-checks',
      title: 'What the checks look for',
      level: 2,
      paras: [
        'Two checks run under **Pages** in the New report pop-up, both ticked as installed: **What the JavaScript gives away** and **API docs, debug pages and limits**. Both look only. The first reads the JavaScript the page visit already saved. The second sends plain requests, with 20 quick ones in a row for the rate-limit test, to the API calls the page visit saw.',
      ],
    },
    {
      id: 'javascript-check',
      title: 'What the JavaScript gives away',
      level: 3,
      list: [
        'Public source maps, which rebuild your original files with their names and comments.',
        'Code that is shipped unminified, developer comments and console logging.',
        'Internal or staging addresses, and admin routes named in the bundle.',
        'A development build running in production.',
        'Request signing or secret-looking values in browser code.',
        'WebMCP tools the page declares to AI agents, flagged when they change data.',
      ],
    },
    {
      id: 'requests-check',
      title: 'API docs, debug pages and limits',
      level: 3,
      list: [
        'GraphQL introspection and public OpenAPI or Swagger files ([[OpenAPI file]]): a full map of your API.',
        'Debug pages such as Spring Boot Actuator, Go’s expvar and pprof, or the Vite client.',
        'Error pages that show a stack trace.',
        'API responses with fields like email, role or password hash. SecFlash keeps the field names, never the values.',
        'An API that answers 20 quick requests in a row with no rate limit.',
        'A Supabase project named in the frontend: whether the anon key can read tables without login ([[Row-level security]] off), and whether any storage bucket is public. SecFlash keeps table and bucket names and row and object counts, never row contents.',
        'Public storage buckets named in the frontend (Supabase Storage, Firebase Storage, S3 or GCS): whether anyone can list them. One listing request each, and no file is downloaded.',
      ],
    },
    {
      id: 'keys-check',
      title: 'AI and payment keys in the frontend',
      level: 3,
      paras: [
        'SecFlash reads your pages, inline state and JavaScript bundles for an [[API key]] that belongs on the server: OpenAI, Anthropic, Google Gemini, Mistral, Groq, OpenRouter, Replicate, Hugging Face, ElevenLabs, Stripe secret keys, and the server keys for Resend, SendGrid and Postmark. A secret key in the browser is critical: anyone who opens the app can use it on your account. SecFlash keeps the first and last four characters of a key and nothing more.',
        'A key that is made for the browser, such as a Stripe publishable key (`pk_`), a Supabase anon key or a Google Maps key, is shown as a reminder to restrict it. A Supabase `service_role` key, which skips every database rule, is always critical.',
      ],
    },
    {
      id: 'score',
      title: 'How the score works',
      level: 2,
      paras: [
        'The score starts at 100 and each kind of giveaway takes points off once, however many files it shows up in. The biggest cost 30: your source code (a source map with the original files, a public `.git` or `.svn` folder, a backup archive), secret keys in the JavaScript and a Supabase table anyone can read. Extra user fields in API responses cost 20, GraphQL introspection, open debug pages and public buckets 15, a public OpenAPI file 10, and smaller leaks 3 to 10.',
        'A public `.git` folder shows up as two files, `.git/HEAD` and `.git/config`, and each costs 30. Public folders and backups are found by **Exposed files**: tick it in the New report pop-up to look for them.',
        'The Exposure score stands by itself, apart from the Security score, and joins the app’s overall score once an RE check has run. 90 or more means little worth stealing. 50 to 89 means some exposure. Under 50 means a reverse engineer gets a lot.',
      ],
    },
    {
      id: 'fix-plan',
      title: 'The fix plan and the guides',
      level: 2,
      paras: [
        '**Fix plan** on the app’s **Exposure** page lists the open items with the biggest giveaway first. Each has steps for your build tool and **Copy fix prompt**, a prompt you paste into your coding agent.',
        'Two guides go with it: [Protect a web app](/docs/protect-web-app) and [Protect mobile and desktop apps](/docs/protect-mobile-desktop).',
      ],
    },
    {
      id: 'mobile-builds',
      title: 'Mobile builds',
      level: 2,
      paras: [
        'A website app is checked by its address. An Android or iOS build is checked when you upload it: **Add app**, **Mobile build** takes an `.apk` or `.ipa` file. SecFlash reads the file and never installs or runs it.',
        'It reports what anyone who downloads the build can read out of it, such as a build that can be debugged, a debug signing certificate, plain http allowed, parts open to other apps, source maps, staging addresses and secret keys (codes SF-EXP-601 to SF-EXP-623).',
        'For an Android build it also turns the app’s code back into source and reads it: a password written to the device log, an encryption key written in the code, a database query joined from text. Each of those issues names the class and the method it is in.',
      ],
    },
  ],
}

export const PROTECT_WEB_PAGE: DocPage = {
  id: 'protect-web-app',
  label: 'Protect a web app',
  summary: 'Keep logic on the server, lock the API, and stop giving your code away.',
  keywords:
    'reverse engineering source maps minify obfuscate rate limit turnstile graphql supabase firebase bucket webmcp',
  blocks: [
    {
      id: 'server-side',
      title: 'Keep the valuable parts on the server',
      level: 2,
      paras: [
        'Anything shipped to the browser is public. Prices, discounts, limits, AI prompts, scoring rules and every key with real power belong on the server. The browser sends what the user did and shows what the server answers.',
        'A test: if someone copied your whole frontend, could they run your product without your server? If yes, logic has leaked into the client.',
      ],
    },
    {
      id: 'lock-api',
      title: 'Lock the API',
      level: 2,
      steps: [
        'Check login and permissions on every endpoint, on the server. A hidden route or button still answers anyone who calls it.',
        'Return the fields the page needs and no more: use a response schema or serializer per endpoint.',
        'Add a [[rate limit]] per IP and per account, and answer 429 with `Retry-After` when it trips.',
        'For sign-up, login and anything costly, add a bot check such as Cloudflare Turnstile.',
      ],
      links: [
        { label: 'OWASP API Security Top 10', url: 'https://owasp.org/API-Security/' },
        { label: 'Cloudflare Turnstile', url: 'https://developers.cloudflare.com/turnstile/' },
        {
          label: 'Cloudflare rate limiting rules',
          url: 'https://developers.cloudflare.com/waf/rate-limiting-rules/',
        },
      ],
    },
    {
      id: 'source-maps',
      title: 'Stop publishing source maps',
      level: 2,
      paras: [
        'A public [[source map]] gives anyone your original code. Turn them off for production builds, or build them hidden and upload them privately to your error tracker.',
      ],
      code: "// Vite\nexport default { build: { sourcemap: false } }\n\n// Next.js (false as installed)\nmodule.exports = { productionBrowserSourceMaps: false }\n\n// webpack\nmodule.exports = { mode: 'production', devtool: false }",
      links: [
        { label: 'Vite build options', url: 'https://vite.dev/config/build-options' },
        {
          label: 'Next.js source maps',
          url: 'https://nextjs.org/docs/app/api-reference/config/next-config-js/productionBrowserSourceMaps',
        },
        {
          label: 'Sentry: hidden source maps',
          url: 'https://docs.sentry.io/platforms/javascript/sourcemaps/',
        },
      ],
    },
    {
      id: 'minify',
      title: 'Minify, and strip comments and logging',
      level: 2,
      paras: [
        'Minifying shortens every name and removes spacing, so the code is hard to read. Production builds should be minified, with comments, console calls and debugger statements removed. Most build tools do this in production mode. Check that you deploy the build output and not the dev server.',
        'Obfuscation (for example javascript-obfuscator) scrambles the code further. It makes bundles bigger and slower and slows a reader down, so use it on the one or two files with sensitive client logic, if at all.',
      ],
      links: [
        { label: 'Terser options', url: 'https://terser.org/docs/options/' },
        { label: 'esbuild drop option', url: 'https://esbuild.github.io/api/#drop' },
        {
          label: 'javascript-obfuscator',
          url: 'https://github.com/javascript-obfuscator/javascript-obfuscator',
        },
      ],
    },
    {
      id: 'api-maps',
      title: 'Keep the map of your API private',
      level: 2,
      list: [
        'GraphQL: turn introspection off in production (Apollo Server: `introspection: false`).',
        'OpenAPI and Swagger: put the docs behind login, or turn them off in production.',
        'Debug pages: let Spring Boot Actuator expose health alone, set Django `DEBUG = False` and Laravel `APP_DEBUG=false`.',
        'Errors: show a plain error page and log the details on the server.',
      ],
      links: [
        {
          label: 'Apollo Server: introspection',
          url: 'https://www.apollographql.com/docs/apollo-server/api/apollo-server#introspection',
        },
        {
          label: 'Spring Boot Actuator endpoints',
          url: 'https://docs.spring.io/spring-boot/reference/actuator/endpoints.html',
        },
      ],
    },
    {
      id: 'backend-services',
      title: 'Supabase, Firebase and storage buckets',
      level: 2,
      paras: [
        'Backends like Supabase and Firebase put a key in the browser on purpose, so your database is as safe as its access rules. The anon key is harmless with [[Row-level security]] on. With it off, anyone who reads the key from your bundle can download every table through the REST API.',
      ],
      steps: [
        'Turn on Row Level Security for every Supabase table and write a policy per table so each user reads their own rows. A table with RLS on and no policy returns nothing.',
        'Keep the `service_role` key on the server. It skips every rule.',
        'Make storage buckets private and serve files through short-lived signed URLs. Supabase: turn the bucket’s Public toggle off and add storage policies. S3 and GCS: remove public-read and anonymous List. Firebase Storage: require auth in the storage rules.',
        'Move AI and payment keys (OpenAI, Anthropic, Gemini, Stripe secret keys, mail server keys) to your server and call those services from there. The browser talks to your API alone.',
      ],
      links: [
        {
          label: 'Supabase Row Level Security',
          url: 'https://supabase.com/docs/guides/database/postgres/row-level-security',
        },
        {
          label: 'Supabase Storage access control',
          url: 'https://supabase.com/docs/guides/storage/security/access-control',
        },
        {
          label: 'Firebase Storage security rules',
          url: 'https://firebase.google.com/docs/storage/security',
        },
      ],
    },
    {
      id: 'webmcp',
      title: 'Tools for AI agents',
      level: 2,
      paras: [
        'If your page declares WebMCP tools, any AI agent visiting the page sees them and can call them. Declare read-only tools publicly, and make every tool that changes data check the user’s login and permissions on the server, like any other API call.',
      ],
    },
  ],
}

export const PROTECT_MOBILE_PAGE: DocPage = {
  id: 'protect-mobile-desktop',
  label: 'Protect mobile and desktop apps',
  summary: 'Android, iOS and Electron: the steps that make a shipped app hard to copy.',
  keywords:
    'android ios electron apk ipa r8 proguard play integrity app attest pinning obfuscation asar',
  blocks: [
    {
      id: 'same-rule',
      title: 'The same rule applies',
      level: 2,
      paras: [
        'A shipped app can always be unpacked: Android APKs are turned back into near-source, iOS and desktop programs are read with free disassemblers, and an Electron app is JavaScript in an archive. Keep logic and secrets on your server, and make your API reject clients that aren’t your real app.',
        'SecFlash reads an Android or iOS build you upload under **Add app**, **Mobile build**, and reports what it gives away. See [RE exposure](/docs/re-exposure#mobile-builds).',
      ],
    },
    {
      id: 'android',
      title: 'Android',
      level: 2,
      steps: [
        'Turn on R8 for release builds (`minifyEnabled true`) so class and method names are shortened and unused code removed.',
        'Ship release builds with `debuggable false`.',
        'Use Play Integrity so your server can check that a request comes from your real app on a real device.',
        'Keep API secrets out of the APK: out of strings, resources and BuildConfig.',
      ],
      links: [
        {
          label: 'Shrink, obfuscate and optimize (R8)',
          url: 'https://developer.android.com/build/shrink-code',
        },
        {
          label: 'Play Integrity API',
          url: 'https://developer.android.com/google/play/integrity',
        },
      ],
    },
    {
      id: 'ios',
      title: 'iOS',
      level: 2,
      steps: [
        'Strip debug symbols from release builds.',
        'Use App Attest (DeviceCheck) so your server can check requests come from your genuine app.',
        'Keep secrets out of the bundle and `Info.plist`.',
      ],
      links: [
        {
          label: 'App Attest',
          url: 'https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity',
        },
      ],
    },
    {
      id: 'electron',
      title: 'Electron',
      level: 2,
      list: [
        'An ASAR archive unpacks with one command, so treat everything in it as public.',
        'Keep `contextIsolation` on and `nodeIntegration` off, and expose narrow functions through the preload script.',
        'Keep source maps and secrets out of the app package.',
      ],
      links: [
        {
          label: 'Electron security checklist',
          url: 'https://www.electronjs.org/docs/latest/tutorial/security',
        },
      ],
    },
    {
      id: 'pinning',
      title: 'Certificate pinning and anti-tamper',
      level: 2,
      paras: [
        'Certificate pinning makes the app accept your server’s [[certificate]] and no other, which stops casual traffic inspection. Anti-tamper and anti-debug checks slow down someone patching the app. A determined attacker gets past both, and pinning can lock users out when certificates rotate. Use them on top of server-side checks.',
      ],
      links: [{ label: 'OWASP MASVS', url: 'https://mas.owasp.org/MASVS/' }],
    },
  ],
}
