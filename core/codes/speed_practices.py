"""SF-SPD best practices codes (300). Lighthouse audits come in as speed.bp.<audit>.
Uses: core.codes.model.
Used by: core.codes.speed.
"""

from core.codes.model import Code, Preset, Snippet


def _bp(*ids: str) -> tuple[str, ...]:
    return tuple(f"speed.bp.{i}" for i in ids)


SPEED_PRACTICES: list[Code] = [
    # 300 Best practices
    Code(
        "SF-SPD-301",
        "Not every request uses HTTPS",
        _bp("is-on-https", "redirects-http"),
        owasp=("A04",),
        cwe=(319,),
        preset=Preset(
            why="Pages or files loaded over plain http can be read and changed on the way "
            "(public Wi-Fi, a network provider). Browsers block or upgrade http files on https "
            "pages, so some things may not load at all.",
            steps=(
                "Redirect all http traffic to https.",
                "Change http:// addresses of images, scripts and APIs in your pages to https://.",
                "Once everything works over https, send Strict-Transport-Security.",
            ),
            examples=(
                Snippet(
                    "nginx",
                    "server {\n"
                    "  listen 80;\n"
                    "  server_name example.com;\n"
                    "  return 301 https://example.com$request_uri;\n"
                    "}",
                ),
                Snippet(
                    "HTTP header (stopgap)",
                    "Content-Security-Policy: upgrade-insecure-requests",
                ),
            ),
            refs=(
                (
                    "Lighthouse: Does not use HTTPS",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/is-on-https",
                ),
                (
                    "MDN: Mixed content",
                    "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-302",
        "Asks for location on load",
        _bp("geolocation-on-start"),
        preset=Preset(
            why="A location prompt the moment the page opens, before the visitor knows why, is "
            "usually declined and feels intrusive.",
            steps=(
                "Remove getCurrentPosition() and watchPosition() calls that run on page load.",
                "Ask only when the visitor uses a feature that needs it (a 'Stores near me' "
                "button), and handle a no.",
            ),
            refs=(
                (
                    "Lighthouse: Geolocation on start",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/geolocation-on-start",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-303",
        "Asks for notifications on load",
        _bp("notification-on-start"),
        preset=Preset(
            why="Notification prompts on page load are mostly declined and annoy visitors. "
            "Chrome shows a quieter prompt for sites whose prompts are often denied.",
            steps=(
                "Remove Notification.requestPermission() (or the push tool's prompt) from page "
                "load.",
                "Ask after a clear action, like a 'Notify me' button.",
            ),
            refs=(
                (
                    "Lighthouse: Notification on start",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/notification-on-start",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-304",
        "Pasting into fields blocked",
        _bp("paste-preventing-inputs"),
        preset=Preset(
            why="Blocking paste stops people using password managers and makes typing long "
            "codes error-prone. It doesn't make anything safer.",
            steps=(
                "Remove the paste listener that calls preventDefault(), usually on a password "
                "or 'confirm email' field.",
            ),
            refs=(
                (
                    "Lighthouse: Prevents pasting",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/paste-preventing-inputs",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-305",
        "Errors in the browser console",
        _bp("errors-in-console"),
        preset=Preset(
            why="A failing request or script error can mean a feature doesn't load for some "
            "visitors, and console noise makes real problems harder to spot.",
            steps=(
                "Open the page with the browser's developer tools and read the console.",
                "Fix or remove what fails (often a missing file or an API call that 404s).",
            ),
        ),
    ),
    Code(
        "SF-SPD-306",
        "Issues in the browser's Issues panel",
        _bp("inspector-issues"),
        preset=Preset(
            why="Chrome logged problems with this page in its Issues panel: cookies that are or "
            "will be blocked, mixed content, CORS or Content-Security-Policy errors. Some "
            "already break things for some visitors.",
            steps=(
                "Open DevTools, then the Issues panel, and work through the items (the evidence "
                "names the kinds).",
            ),
            refs=(
                (
                    "Chrome DevTools: Issues panel",
                    "https://developer.chrome.com/docs/devtools/issues",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-307",
        "Deprecated browser APIs",
        _bp("deprecations"),
        preset=Preset(
            why="The page uses browser features that are being removed. They will stop working "
            "in a future browser version, with no warning to your visitors.",
            steps=(
                "Read the deprecation messages in the evidence or the DevTools console; each "
                "names the replacement.",
                "It's often an old library: update it.",
            ),
            refs=(
                (
                    "Lighthouse: Uses deprecated APIs",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/deprecations",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-308",
        "Images shown at the wrong ratio",
        _bp("image-aspect-ratio"),
        preset=Preset(
            why="An image shown at a different shape than its file is stretched or squashed, "
            "which looks broken.",
            steps=(
                "Make the width and height match the file's real proportions.",
                "If the box must have a fixed shape, crop with CSS object-fit: cover instead of "
                "stretching.",
            ),
            snippet=Snippet(
                "CSS",
                ".card img { width: 100%; height: 200px; object-fit: cover; }",
            ),
            refs=(
                (
                    "Lighthouse: Incorrect aspect ratio",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/image-aspect-ratio",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-309",
        "Images too low-resolution",
        _bp("image-size-responsive"),
        preset=Preset(
            why="Images are smaller than the space they fill on this screen (counting its pixel "
            "density), so they look blurry on sharp phone and laptop screens.",
            steps=(
                "Serve a larger version for high-density screens with srcset (1x, 2x).",
                "For logos and icons, use SVG.",
            ),
            snippet=Snippet(
                "HTML",
                '<img src="/logo.png" srcset="/logo.png 1x, /logo@2x.png 2x"\n'
                '     width="120" height="40" alt="Acme">',
            ),
            refs=(
                (
                    "MDN: Responsive images",
                    "https://developer.mozilla.org/en-US/docs/Web/HTML/Guides/Responsive_images",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-310",
        "Missing doctype",
        _bp("doctype"),
        preset=Preset(
            why="Without <!doctype html> browsers switch to quirks mode, an old compatibility "
            "mode where layout and CSS behave differently.",
            steps=("Put <!doctype html> as the very first line of every page.",),
            snippet=Snippet(
                "HTML",
                '<!doctype html>\n<html lang="en">',
            ),
            refs=(
                (
                    "Lighthouse: Missing doctype",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/doctype",
                ),
                (
                    "MDN: Quirks mode",
                    "https://developer.mozilla.org/en-US/docs/Web/HTML/Guides/Quirks_mode_and_standards_mode",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-311",
        "Character set not declared",
        _bp("charset"),
        preset=Preset(
            why="The page doesn't declare its character encoding early enough, so the browser "
            "may guess wrong and show garbled letters (é as Ã©).",
            steps=(
                'Put <meta charset="utf-8"> as the first element in <head>; it must sit '
                "inside the first 1024 bytes.",
                "Or send Content-Type: text/html; charset=utf-8 from the server.",
            ),
            snippet=Snippet(
                "HTML",
                '<head>\n  <meta charset="utf-8">',
            ),
            refs=(
                (
                    "Lighthouse: Charset",
                    "https://developer.chrome.com/docs/lighthouse/best-practices/charset",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-312",
        "Third-party cookies",
        _bp("third-party-cookies"),
        preset=Preset(
            why="The page uses cookies from other domains. Safari and Firefox restrict "
            "third-party cookies by default, so features built on them (embedded logins, some "
            "chat or payment widgets) can break there, and they are a privacy concern.",
            steps=(
                "List the domains in the evidence and drop trackers you don't need.",
                "For your own embedded service, use the Partitioned attribute (CHIPS) if the "
                "cookie only needs to work inside one site.",
            ),
            snippet=Snippet(
                "HTTP header",
                "Set-Cookie: __Host-widget=abc; Secure; Path=/; SameSite=None; Partitioned",
            ),
            refs=(
                (
                    "MDN: Third-party cookies",
                    "https://developer.mozilla.org/en-US/docs/Web/Privacy/Guides/Third-party_cookies",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-313",
        "Broken source maps",
        _bp("valid-source-maps"),
        preset=Preset(
            why="Lighthouse found source maps for the page's large scripts that are missing or "
            "can't be read, which makes errors hard to debug.",
            steps=(
                "If you serve maps, fix the broken ones (the evidence names the file and the "
                "error).",
                "If you keep maps private on purpose, ignore this finding with a reason.",
            ),
            false_alarm="Public source maps hand out your source code (SF-EXP-101); keeping "
            "them private and uploading them to your error tracker is the safer choice.",
        ),
    ),
    Code("SF-SPD-399", "Other best-practice audit", ("speed.bp.",), catch_all=True),
]
