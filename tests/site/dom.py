"""The fake test site's page markup for the DOM exposure check: what the bad home page leaves in
its HTML for a reader to find, and the clean version the good one has.
Uses: nothing. Used by: tests.site.server, tests.test_re_dom.
"""

# What the DOM exposure check must find on the bad site: page data with secrets and other users'
# emails, a price the browser sends, a token, comments, a hidden admin link and a generator tag.
DOM_BAD = (
    '<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"reviews":['
    '{"author":"ann@fakeshop.test","role":"admin"},{"author":"bob@fakeshop.test","role":"user"}],'
    '"config":{"stripeSecretKey":"sk_test_fake","dbUrl":"postgres://u:p@db.internal:5432/x"}}}}'
    "</script>"
    '<form action="/cart"><input type="hidden" name="unit_price" value="19.99">'
    '<input type="hidden" name="csrf_token" value="abc123"></form>'
    '<div data-user-id="4711" '
    'data-session="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"></div>'
    "<!-- TODO: remove the debug login before launch, backend at http://10.0.4.2:8080 -->"
    '<nav style="display:none"><a href="/admin/dashboard">Admin</a></nav>'
    '<meta name="generator" content="WordPress 6.4.2">'
    # Inertia shares the whole user row: a two-factor secret and remember token.
    '<div id="app" data-page="{&quot;props&quot;:{&quot;auth&quot;:{&quot;user&quot;:'
    '{&quot;two_factor_secret&quot;:&quot;JBSWY3DPEHPK3PXP&quot;}}}}"></div>'
    # A database dump that is really there, a backup that isn't, a developer tunnel and a
    # Firebase database: only the dump is fetched and confirmed.
    '<a href="/exports/customers-2026-03-01.sql">Export</a><a href="/config.php.bak">x</a>'
    '<a href="https://f00d-12-34.ngrok-free.app/">Preview</a>'
    '<link rel="preconnect" href="https://fakeshop-prod.firebaseio.com">'
    '<link rel="canonical" href="https://staging.fakeshop.test/">'
    "<!-- login: demo / password: Demo1234 -->"
    # A key-shaped fake built at run time, so no key-like string sits in the repo.
    f'<div data-ai-config="{"sk-" + "proj-" + "Fake0nly" * 6}"></div>'
)
# The good site has the same kinds of things done right: none of it may be reported.
DOM_GOOD = (
    '<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"title":"Shop",'
    '"items":[{"id":1,"name":"Mug"}]}},"page":"/","buildId":"b1"}</script>'
    '<form action="/login"><input type="hidden" name="csrf_token" value="abc123"></form>'
    "<!--$--><!--/$--><!-- page footer -->"
    '<nav style="display:none"><a href="/about">About us</a></nav>'
    '<meta name="generator" content="Hugo">'
    # App Router flight data and an Astro island holding only what the page shows.
    '<script>self.__next_f.push([1,"0:[\\"$\\",\\"main\\",null,{\\"children\\":\\"Mugs\\"}]\\n"])'
    "</script>"
    '<astro-island props="{&quot;title&quot;:[0,&quot;Mugs&quot;]}"></astro-island>'
)
