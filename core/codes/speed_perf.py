"""SF-SPD performance codes (100). Lighthouse audits come in as speed.lh.<audit>; Lighthouse 12+
renamed several performance audits to "...-insight", so a code lists both names. A flat table.
Uses: core.codes.model. Used by: core.codes.speed.
"""

from core.codes.model import Code, Preset, Snippet


def _lh(*ids: str) -> tuple[str, ...]:
    return tuple(f"speed.lh.{i}" for i in ids)


SPEED_PERF: list[Code] = [
    # 100 Performance
    Code(
        "SF-SPD-101",
        "Main thread blocked too long",
        ("speed.tbt",),
        preset=Preset(
            why="While the browser runs long scripts the page can't react to taps and clicks, "
            "so it feels frozen even though it looks ready.",
            steps=(
                "Find the heaviest scripts in the Speed page's list of savings.",
                "Load what isn't needed for the first view later (dynamic import, defer).",
                "Drop or delay third-party scripts that aren't essential.",
            ),
            refs=(
                ("web.dev: Total Blocking Time", "https://web.dev/articles/tbt"),
                ("web.dev: Optimize long tasks", "https://web.dev/articles/optimize-long-tasks"),
            ),
        ),
    ),
    Code(
        "SF-SPD-102",
        "Layout shifts while loading",
        ("speed.cls",),
        preset=Preset(
            why="Content that jumps while the page loads makes people tap the wrong thing, and "
            "Google uses this number in search ranking.",
            steps=(
                "Give images and videos a width and height (or an aspect-ratio).",
                "Reserve space for ads, banners and embeds before they load.",
                "Use font-display: optional or a size-matched fallback font.",
            ),
            examples=(
                Snippet(
                    "HTML",
                    '<img src="/photo.webp" width="800" height="600" alt="">',
                ),
                Snippet(
                    "CSS",
                    ".embed { aspect-ratio: 16 / 9; }\n.banner-slot { min-height: 90px; }",
                ),
            ),
            refs=(
                (
                    "web.dev: Optimize Cumulative Layout Shift",
                    "https://web.dev/articles/optimize-cls",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-103",
        "HTML sent uncompressed",
        ("headers.no_compression",),
        passed="Text compressed",
        sources=("headers",),
        preset=Preset(
            why="Uncompressed HTML is several times bigger than it needs to be, which slows "
            "every first visit, most on phones.",
            steps=("Turn on gzip or brotli for text responses in the web server or CDN.",),
            snippet=Snippet(
                "nginx", "gzip on;\ngzip_types text/html text/css application/javascript;"
            ),
            examples=(
                Snippet(
                    "Caddyfile",
                    "example.com {\n\tencode\n\tfile_server\n}",
                ),
            ),
            false_alarm="Vercel, Netlify and Cloudflare compress for you; if this shows up "
            "there, check whether another proxy in front of them strips it.",
            refs=(
                ("nginx: gzip module", "https://nginx.org/en/docs/http/ngx_http_gzip_module.html"),
                ("Caddy: encode", "https://caddyserver.com/docs/caddyfile/directives/encode"),
                (
                    "Cloudflare: Compression",
                    "https://developers.cloudflare.com/speed/optimization/content/compression/",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-104",
        "Largest content appears slowly",
        ("speed.lcp",),
        preset=Preset(
            why="People leave pages that feel slow, and Google uses this number (Largest "
            "Contentful Paint) in search ranking. 2.5 s or less is good.",
            steps=(
                "Find the largest element in the evidence (often a hero image or heading).",
                "Serve images as WebP or AVIF, at most twice their display size.",
                "Mark the main image as high priority and don't lazy-load it.",
            ),
            snippet=Snippet("HTML", '<img src="/hero.webp" alt="" fetchpriority="high">'),
            examples=(
                Snippet(
                    "Next.js",
                    '<Image src="/hero.jpg" width={1200} height={600} alt="" '
                    'fetchPriority="high" />',
                ),
            ),
            refs=(
                (
                    "web.dev: Optimize Largest Contentful Paint",
                    "https://web.dev/articles/optimize-lcp",
                ),
                (
                    "Next.js: Image component",
                    "https://nextjs.org/docs/app/api-reference/components/image",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-105",
        "Redirects before the page",
        ("headers.redirect_chain",),
        passed="No redirect chain before the page",
        sources=("headers",),
        preset=Preset(
            why="Every redirect is another round trip before the page can start loading.",
            steps=("Link straight to the final address, and redirect http and www in one step.",),
            examples=(
                Snippet(
                    "nginx",
                    "server {\n"
                    "  listen 80;\n"
                    "  server_name example.com www.example.com;\n"
                    "  return 301 https://example.com$request_uri;\n"
                    "}",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-110",
        "Unused JavaScript",
        _lh("unused-javascript"),
        preset=Preset(
            why="The browser downloads and parses code the page never runs, which delays "
            "everything else.",
            steps=(
                "Split bundles per page (dynamic import) so each page loads only its code.",
                "Remove libraries you no longer use.",
            ),
            examples=(
                Snippet(
                    "React / Vite",
                    "const Chart = lazy(() => import('./Chart'))",
                ),
                Snippet(
                    "Next.js",
                    "import dynamic from 'next/dynamic'\n"
                    "const Chart = dynamic(() => import('./Chart'))",
                ),
            ),
            refs=(
                (
                    "Lighthouse: Reduce unused JavaScript",
                    "https://developer.chrome.com/docs/lighthouse/performance/unused-javascript",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-111",
        "Unused CSS",
        _lh("unused-css-rules"),
        preset=Preset(
            why="The browser has to download and read every stylesheet before it draws the "
            "page, including rules this page never uses.",
            steps=(
                "Open the page in Chrome DevTools, Coverage tab, to see how much of each "
                "stylesheet is unused.",
                "Inline the small CSS the first view needs and load the rest without blocking.",
                "Load CSS per page or component instead of one big file, and remove styles for "
                "things you deleted.",
            ),
            false_alarm="CSS for menus, dialogs or other pages counts as unused on this load; "
            "splitting it out only pays off when the file is large.",
            refs=(
                (
                    "Lighthouse: Reduce unused CSS",
                    "https://developer.chrome.com/docs/lighthouse/performance/unused-css-rules",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-112",
        "Render-blocking resources",
        _lh("render-blocking-resources", "render-blocking-insight"),
        preset=Preset(
            why="Stylesheets, fonts and scripts in the page head make the browser wait before "
            "it draws anything.",
            steps=(
                "Inline the small CSS the first view needs and load the rest later.",
                "Add defer to scripts in the head.",
                "Self-host fonts and preload the one the first view uses.",
            ),
            examples=(
                Snippet(
                    "HTML",
                    '<script src="/app.js" defer></script>',
                ),
                Snippet(
                    "HTML",
                    '<link rel="preload" href="/fonts/brand.woff2" as="font" '
                    'type="font/woff2" crossorigin>',
                ),
            ),
            refs=(
                (
                    "Lighthouse: Render-blocking resources",
                    "https://developer.chrome.com/docs/lighthouse/performance/render-blocking-resources",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-113",
        "Images not optimised",
        _lh("uses-optimized-images", "modern-image-formats", "image-delivery-insight"),
        preset=Preset(
            why="Large images are usually most of a page's weight; on phones they decide how "
            "fast the page appears.",
            steps=(
                "Serve WebP or AVIF instead of PNG and JPEG.",
                "Compress images (quality 75 to 85 is usually invisible).",
            ),
            examples=(
                Snippet(
                    "next.config.js",
                    "module.exports = { images: { formats: ['image/avif', 'image/webp'] } }",
                ),
                Snippet(
                    "HTML",
                    "<picture>\n"
                    '  <source srcset="/photo.avif" type="image/avif">\n'
                    '  <source srcset="/photo.webp" type="image/webp">\n'
                    '  <img src="/photo.jpg" width="800" height="600" alt="">\n'
                    "</picture>",
                ),
            ),
            refs=(
                (
                    "web.dev: Choose the right image format",
                    "https://web.dev/articles/choose-the-right-image-format",
                ),
                (
                    "Next.js: Image component",
                    "https://nextjs.org/docs/app/api-reference/components/image",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-114",
        "Images larger than shown",
        _lh("uses-responsive-images"),
        preset=Preset(
            why="The page downloads images bigger than the size they are shown at, so phones "
            "fetch pixels nobody sees.",
            steps=(
                "Offer several sizes with srcset and sizes, so the browser picks the smallest "
                "one that looks sharp.",
                "Or let an image service resize for you: next/image, Vercel or Netlify image "
                "optimisation, Cloudflare Images.",
            ),
            examples=(
                Snippet(
                    "HTML",
                    '<img src="/photo-800.webp"\n'
                    '     srcset="/photo-400.webp 400w, /photo-800.webp 800w, '
                    '/photo-1600.webp 1600w"\n'
                    '     sizes="(max-width: 600px) 100vw, 50vw"\n'
                    '     width="800" height="600" alt="">',
                ),
                Snippet(
                    "Next.js",
                    '<Image src="/photo.jpg" width={1600} height={1200}\n'
                    '  sizes="(max-width: 768px) 100vw, 50vw" alt="" />',
                ),
            ),
            refs=(
                (
                    "Lighthouse: Properly size images",
                    "https://developer.chrome.com/docs/lighthouse/performance/uses-responsive-images",
                ),
                (
                    "MDN: Responsive images",
                    "https://developer.mozilla.org/en-US/docs/Web/HTML/Guides/Responsive_images",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-115",
        "Offscreen images loaded early",
        _lh("offscreen-images"),
        preset=Preset(
            why="Images below the first screen are downloaded during load, and take bandwidth "
            "from what the visitor sees first.",
            steps=(
                'Add loading="lazy" to images below the first screen.',
                "Never lazy-load the main image at the top of the page (SF-SPD-131).",
                "Give lazy images a width and height so they don't shift the layout when they "
                "arrive.",
            ),
            snippet=Snippet(
                "HTML",
                '<img src="/gallery-1.webp" loading="lazy" width="600" height="400" alt="">',
            ),
            refs=(
                (
                    "web.dev: Lazy-loading images",
                    "https://web.dev/articles/browser-level-image-lazy-loading",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-116",
        "Unminified JavaScript",
        _lh("unminified-javascript"),
        preset=Preset(
            why="Minifying strips spaces, comments and long names. Unminified scripts are "
            "bigger and take longer to download and parse.",
            steps=(
                "Build with your tool's production mode: Vite, Next.js (next build) and webpack "
                "in production mode minify by default.",
                "Deploy the build output, not the source folder.",
            ),
            examples=(
                Snippet(
                    "webpack.config.js",
                    "module.exports = { mode: 'production' }",
                ),
            ),
            false_alarm="The file may be a third-party script you don't control: check the "
            "addresses in the evidence.",
            refs=(
                (
                    "Lighthouse: Minify JavaScript",
                    "https://developer.chrome.com/docs/lighthouse/performance/unminified-javascript",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-117",
        "Unminified CSS",
        _lh("unminified-css"),
        preset=Preset(
            why="Unminified stylesheets carry spaces and comments the browser doesn't need, and "
            "they block drawing the page until they are downloaded.",
            steps=(
                "Turn on CSS minification in your build: Vite and Next.js minify CSS in "
                "production builds; with PostCSS add cssnano.",
                "On a CMS, check whether a theme or plugin serves its own unminified file.",
            ),
            refs=(
                (
                    "Lighthouse: Minify CSS",
                    "https://developer.chrome.com/docs/lighthouse/performance/unminified-css",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-118",
        "Text not compressed",
        _lh("uses-text-compression"),
        preset=Preset(
            why="Scripts, stylesheets and other text files are sent without gzip, brotli or "
            "zstd, so they are often several times bigger than they need to be.",
            steps=(
                "Turn on compression for text files in the web server, CDN or host.",
                "Vercel, Netlify and Cloudflare compress by default: if this shows up there, "
                "check the file's Content-Encoding header in the browser's Network tab and "
                "whether a proxy in front strips it.",
            ),
            examples=(
                Snippet(
                    "nginx",
                    "gzip on;\n"
                    "# text/html is always compressed once gzip is on\n"
                    "gzip_types text/css application/javascript application/json image/svg+xml;",
                ),
                Snippet(
                    "Caddyfile",
                    "example.com {\n\tencode\n\tfile_server\n}",
                ),
            ),
            refs=(
                (
                    "Lighthouse: Enable text compression",
                    "https://developer.chrome.com/docs/lighthouse/performance/uses-text-compression",
                ),
                ("nginx: gzip module", "https://nginx.org/en/docs/http/ngx_http_gzip_module.html"),
                ("Caddy: encode", "https://caddyserver.com/docs/caddyfile/directives/encode"),
            ),
        ),
    ),
    Code(
        "SF-SPD-119",
        "Slow server response",
        _lh("server-response-time", "document-latency-insight"),
        preset=Preset(
            why="Nothing can start until the server answers the first request. A slow answer "
            "delays every other number on this page.",
            steps=(
                "Cache pages that are the same for everyone (CDN or full-page cache).",
                "Look for slow database queries or outside API calls on page load.",
            ),
            false_alarm="A cold start on serverless hosting (the first request after a quiet "
            "spell) can make one test slow; run it again to confirm.",
            refs=(("web.dev: Time to First Byte", "https://web.dev/articles/ttfb"),),
        ),
    ),
    Code(
        "SF-SPD-120",
        "Multiple page redirects",
        _lh("redirects"),
        preset=Preset(
            why="The page is reached through two or more redirects. Each one is a full round "
            "trip before anything loads, slowest on mobile networks.",
            steps=(
                "Point links, ads, emails and the sitemap at the final address.",
                "Send http and www to the final https address in one redirect, not a chain.",
            ),
            examples=(
                Snippet(
                    "nginx",
                    "server {\n"
                    "  listen 80;\n"
                    "  server_name example.com www.example.com;\n"
                    "  return 301 https://example.com$request_uri;\n"
                    "}",
                ),
            ),
            refs=(
                (
                    "Lighthouse: Avoid multiple page redirects",
                    "https://developer.chrome.com/docs/lighthouse/performance/redirects",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-121",
        "Animated GIFs",
        _lh("efficient-animated-content"),
        preset=Preset(
            why="Animated GIF is a very inefficient video format. The same clip as MP4 or WebM "
            "is usually a fraction of the size.",
            steps=(
                "Convert the GIF to WebM and MP4 (ffmpeg does both).",
                "Show it with a muted, looping, autoplaying <video> instead of <img>.",
            ),
            examples=(
                Snippet(
                    "HTML",
                    "<video autoplay loop muted playsinline>\n"
                    '  <source src="/clip.webm" type="video/webm">\n'
                    '  <source src="/clip.mp4" type="video/mp4">\n'
                    "</video>",
                ),
                Snippet(
                    "ffmpeg",
                    "ffmpeg -i clip.gif -c vp9 -b:v 0 -crf 41 clip.webm\n"
                    "ffmpeg -i clip.gif -b:v 0 -crf 25 -f mp4 -vcodec libx264 "
                    "-pix_fmt yuv420p clip.mp4",
                ),
            ),
            refs=(
                (
                    "web.dev: Replace GIFs with video",
                    "https://web.dev/articles/replace-gifs-with-videos",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-122",
        "Duplicated JavaScript",
        _lh("duplicated-javascript", "duplicated-javascript-insight"),
        preset=Preset(
            why="The same library or module ships more than once, in different bundles or "
            "versions, so visitors download and run it twice.",
            steps=(
                "Find where each copy comes from with a bundle analyser "
                "(rollup-plugin-visualizer, @next/bundle-analyzer or webpack-bundle-analyzer).",
                "Line up dependency versions so one copy is shared, then dedupe the lockfile.",
            ),
            examples=(
                Snippet(
                    "npm",
                    "npm ls lodash   # who pulls in which version\nnpm dedupe",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-123",
        "Legacy JavaScript",
        _lh("legacy-javascript", "legacy-javascript-insight"),
        preset=Preset(
            why="Your bundles carry polyfills and rewritten code for old browsers, so every "
            "modern browser downloads and runs code it doesn't need.",
            steps=(
                "Set your build's browser targets (browserslist, or build.target in Vite) to "
                "the browsers you actually support.",
                "Remove polyfill imports (core-js and similar) for features modern browsers have.",
            ),
            examples=(
                Snippet(
                    "package.json",
                    '"browserslist": ["defaults and fully supports es6-module"]',
                ),
            ),
            false_alarm="If you must support old browsers (locked-down company or school "
            "devices), the extra code may be needed; serve it only to them.",
            refs=(
                (
                    "web.dev: Serve modern code to modern browsers",
                    "https://web.dev/articles/serve-modern-code-to-modern-browsers",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-124",
        "Short cache lifetimes",
        _lh("uses-long-cache-ttl", "cache-insight"),
        preset=Preset(
            why="Files without a long cache lifetime are downloaded again on every visit.",
            steps=(
                "Give versioned files (with a hash in the name) Cache-Control: public, "
                "max-age=31536000, immutable.",
            ),
            snippet=Snippet("HTTP header", "Cache-Control: public, max-age=31536000, immutable"),
            examples=(
                Snippet(
                    "nginx",
                    "location /assets/ {\n"
                    '  add_header Cache-Control "public, max-age=31536000, immutable";\n'
                    "}",
                ),
                Snippet(
                    "Caddyfile",
                    "@hashed path /assets/*\n"
                    'header @hashed Cache-Control "public, max-age=31536000, immutable"',
                ),
                Snippet(
                    "Netlify _headers",
                    "/assets/*\n  Cache-Control: public, max-age=31536000, immutable",
                ),
                Snippet(
                    "vercel.json",
                    "{\n"
                    '  "headers": [{\n'
                    '    "source": "/assets/(.*)",\n'
                    '    "headers": [{ "key": "Cache-Control", "value": "public, '
                    'max-age=31536000, immutable" }]\n'
                    "  }]\n"
                    "}",
                ),
            ),
            false_alarm="Files from other companies (analytics, widgets) set their own cache "
            "times, and you can't change those.",
            refs=(
                ("web.dev: HTTP cache", "https://web.dev/articles/http-cache"),
                (
                    "Vercel: Cache-Control headers",
                    "https://vercel.com/docs/caching/cache-control-headers",
                ),
                ("Netlify: Custom headers", "https://docs.netlify.com/manage/routing/headers/"),
            ),
        ),
    ),
    Code(
        "SF-SPD-125",
        "Page too heavy",
        _lh("total-byte-weight"),
        preset=Preset(
            why="The page downloads a lot of data in total. Big pages load slowly on mobile "
            "networks and cost visitors on metered data; Lighthouse suggests staying under "
            "about 1,600 KiB.",
            steps=(
                "Sort the files in the evidence by size: images, video, fonts and big scripts "
                "are usually most of it.",
                "Compress and resize images (SF-SPD-113, SF-SPD-114) and lazy-load what's below "
                "the first screen.",
                "Load heavy embeds (video players, maps, chat widgets) only when the visitor "
                "asks for them.",
            ),
            refs=(
                (
                    "Lighthouse: Avoid enormous network payloads",
                    "https://developer.chrome.com/docs/lighthouse/performance/total-byte-weight",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-126",
        "Too many page elements",
        _lh("dom-size", "dom-size-insight"),
        preset=Preset(
            why="The page has a very large number of elements. Lighthouse warns from about 800 "
            "in the body and fails past about 1,400; big pages use more memory and make every "
            "style change and click slower.",
            steps=(
                "Show long lists and tables in pages, or render only the rows in view.",
                "Create menus, tabs and dialogs when they are opened, not on load.",
                "Remove wrapper elements that only exist for layout; CSS grid or flex usually "
                "does without them.",
            ),
            examples=(
                Snippet(
                    "CSS",
                    ".below-fold-section { content-visibility: auto; }",
                ),
            ),
            refs=(
                (
                    "Lighthouse: Avoid an excessive DOM size",
                    "https://developer.chrome.com/docs/lighthouse/performance/dom-size",
                ),
                (
                    "web.dev: DOM size and interactivity",
                    "https://web.dev/articles/dom-size-and-interactivity",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-127",
        "Long script run time",
        _lh("bootup-time", "mainthread-work-breakdown"),
        preset=Preset(
            why="The browser spends a long time parsing, compiling and running JavaScript, and "
            "the page can't react while it does. Lighthouse warns above 2 s of script time and "
            "fails above 3.5 s.",
            steps=(
                "See which scripts take longest in the evidence.",
                "Split code per page and load what the first view doesn't need later (dynamic "
                "import).",
                "Remove or delay heavy third-party tags (SF-SPD-129).",
            ),
            refs=(
                (
                    "Lighthouse: Reduce JavaScript execution time",
                    "https://developer.chrome.com/docs/lighthouse/performance/bootup-time",
                ),
                ("web.dev: Optimize long tasks", "https://web.dev/articles/optimize-long-tasks"),
            ),
        ),
    ),
    Code(
        "SF-SPD-128",
        "Text invisible while fonts load",
        _lh("font-display", "font-display-insight"),
        preset=Preset(
            why="While a web font downloads, text that uses it can stay invisible for up to "
            "about 3 seconds, so visitors see a page without words.",
            steps=(
                "Add font-display: swap (or optional) to every @font-face rule.",
                "Self-host the font and preload the one the first view uses.",
                "Google Fonts by URL: add &display=swap, or better, self-host them.",
            ),
            examples=(
                Snippet(
                    "CSS",
                    "@font-face {\n"
                    "  font-family: 'Brand';\n"
                    "  src: url('/fonts/brand.woff2') format('woff2');\n"
                    "  font-display: swap;\n"
                    "}",
                ),
                Snippet(
                    "Next.js",
                    "import { Inter } from 'next/font/google'\n"
                    "// self-hosted at build time; display defaults to 'swap'\n"
                    "const inter = Inter({ subsets: ['latin'], display: 'swap' })",
                ),
            ),
            refs=(
                (
                    "web.dev: Best practices for fonts",
                    "https://web.dev/articles/font-best-practices",
                ),
                (
                    "Next.js: Font module",
                    "https://nextjs.org/docs/app/api-reference/components/font",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-129",
        "Third-party code slows the page",
        _lh("third-party-summary", "third-parties-insight"),
        preset=Preset(
            why="Scripts from other companies (analytics, chat, ads, tag managers, embeds) hold "
            "up the page. Lighthouse flags them when they block the main thread for 250 ms or "
            "more.",
            steps=(
                "List the third parties in the evidence and remove the ones nobody uses.",
                "Load the rest after the page is ready: defer, or Next.js <Script "
                'strategy="lazyOnload">.',
                "Replace heavy embeds (video, maps, chat) with a light placeholder that loads "
                "the real thing on click.",
            ),
            examples=(
                Snippet(
                    "HTML",
                    '<script src="https://widget.example.com/chat.js" defer></script>',
                ),
                Snippet(
                    "Next.js",
                    "import Script from 'next/script'\n"
                    '<Script src="https://widget.example.com/chat.js" '
                    'strategy="lazyOnload" />',
                ),
            ),
            refs=(
                (
                    "Lighthouse: Reduce the impact of third-party code",
                    "https://developer.chrome.com/docs/lighthouse/performance/third-party-summary",
                ),
                (
                    "web.dev: Third-party JavaScript",
                    "https://web.dev/articles/third-party-javascript",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-130",
        "Missing preconnect",
        _lh("uses-rel-preconnect"),
        preset=Preset(
            why="The page needs files from another domain early (fonts, an API, a CDN), and the "
            "browser only starts connecting when it finds them. A preconnect hint sets up the "
            "connection sooner.",
            steps=(
                'Add <link rel="preconnect"> early in the head for the one or two most '
                "important other domains.",
                "Add crossorigin for font domains, or the connection isn't reused for the font.",
                "Don't preconnect to many domains: unused connections cost time and close after "
                "about 10 seconds.",
            ),
            snippet=Snippet(
                "HTML",
                '<link rel="preconnect" href="https://cdn.example.com" crossorigin>',
            ),
            refs=(
                (
                    "web.dev: Preconnect and dns-prefetch",
                    "https://web.dev/articles/preconnect-and-dns-prefetch",
                ),
                (
                    "Lighthouse: Preconnect to required origins",
                    "https://developer.chrome.com/docs/lighthouse/performance/uses-rel-preconnect",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-131",
        "Main image found late or lazy-loaded",
        _lh("prioritize-lcp-image", "lcp-lazy-loaded", "lcp-discovery-insight"),
        preset=Preset(
            why="The largest element at the top (usually a hero image) is lazy-loaded, or only "
            "found after CSS or scripts run, so it starts downloading late and Largest "
            "Contentful Paint suffers.",
            steps=(
                "Put the main image in the HTML as an <img>, not a CSS background or an image "
                "added by JavaScript.",
                'Remove loading="lazy" from it and add fetchpriority="high".',
                'If it has to be a CSS background, preload it: <link rel="preload" '
                'as="image" href="..." fetchpriority="high">.',
            ),
            examples=(
                Snippet(
                    "HTML",
                    '<img src="/hero.webp" width="1200" height="600" alt="" fetchpriority="high">',
                ),
                Snippet(
                    "Next.js",
                    '<Image src="/hero.jpg" width={1200} height={600} alt="" '
                    'fetchPriority="high" />\n'
                    "// Next.js 15 and older: the priority prop (deprecated in 16)",
                ),
            ),
            refs=(
                (
                    "web.dev: Optimize Largest Contentful Paint",
                    "https://web.dev/articles/optimize-lcp",
                ),
                ("web.dev: Fetch Priority", "https://web.dev/articles/fetch-priority"),
                (
                    "Next.js: Image component",
                    "https://nextjs.org/docs/app/api-reference/components/image",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-132",
        "Layout shift causes",
        _lh("layout-shifts", "cls-culprits-insight"),
        preset=Preset(
            why="Lighthouse names the elements that moved while the page loaded and the likely "
            "cause: images without a size, a web font swapping in, or content added above.",
            steps=(
                "Give images, videos and iframes a width and height (or a CSS aspect-ratio).",
                "Reserve space (min-height) for ads, banners, cookie notices and embeds that "
                "arrive late.",
                "Use font-display: optional or a size-matched fallback font so the font swap "
                "doesn't move text.",
            ),
            examples=(
                Snippet(
                    "CSS",
                    ".ad-slot { min-height: 250px; }\n.embed { aspect-ratio: 16 / 9; }",
                ),
            ),
            refs=(
                (
                    "web.dev: Optimize Cumulative Layout Shift",
                    "https://web.dev/articles/optimize-cls",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-133",
        "Long request chains",
        _lh("critical-request-chains", "network-dependency-tree-insight"),
        preset=Preset(
            why="Some files only start downloading after another one finished (the HTML names a "
            "stylesheet, the stylesheet names a font...). Each step adds a round trip before "
            "the page can draw.",
            steps=(
                "Look at the longest chain in the evidence.",
                "Preload what is found late (fonts named in CSS), inline small critical CSS and "
                "avoid CSS @import.",
                "Add defer or async to scripts the first view doesn't need.",
            ),
            snippet=Snippet(
                "HTML",
                '<link rel="preload" href="/fonts/brand.woff2" as="font" '
                'type="font/woff2" crossorigin>',
            ),
            refs=(
                (
                    "Lighthouse: Critical request chains",
                    "https://developer.chrome.com/docs/lighthouse/performance/critical-request-chains",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-134",
        "Forced reflow",
        _lh("forced-reflow-insight"),
        preset=Preset(
            why="A script changes the page and then reads a size or position straight away "
            "(offsetWidth, getBoundingClientRect...), which forces the browser to redo layout "
            "on the spot. In a loop this freezes the page.",
            steps=(
                "Find the script in the evidence.",
                "Read all sizes first, then make all the changes; don't alternate inside a loop.",
                "Do visual updates in requestAnimationFrame.",
            ),
            examples=(
                Snippet(
                    "JavaScript",
                    "// slow: reads layout after every write\n"
                    "for (const p of paragraphs) p.style.width = `${box.offsetWidth}px`\n"
                    "\n"
                    "// fast: read once, then only write\n"
                    "const width = box.offsetWidth\n"
                    "for (const p of paragraphs) p.style.width = `${width}px`",
                ),
            ),
            refs=(
                (
                    "web.dev: Avoid layout thrashing",
                    "https://web.dev/articles/avoid-large-complex-layouts-and-layout-thrashing",
                ),
            ),
        ),
    ),
    Code("SF-SPD-199", "Other performance audit", ("speed.lh.", "speed."), catch_all=True),
]
