"""Guesses the build tool behind an app's JavaScript so fixes can name the exact setting.

Looks at script URLs and bundle markers only; no network. Returns one of FRAMEWORKS.
Uses: nothing. Used by: worker.jobs.re_exposure.static, .fixes.
"""

import re

FRAMEWORKS = ("next", "nuxt", "sveltekit", "angular", "vite", "cra", "webpack", "plain")

# Checked in order: the more specific tools first (Next and Nuxt use webpack or Vite inside).
_URL_MARKERS: list[tuple[str, str]] = [
    ("next", r"/_next/"),
    ("nuxt", r"/_nuxt/"),
    ("sveltekit", r"/_app/immutable/"),
    ("vite", r"/@vite/|/assets/index-[\w-]{8,}\.js"),
    ("cra", r"/static/js/main\.[0-9a-f]{8}\.(chunk\.)?js"),
]
_TEXT_MARKERS: list[tuple[str, str]] = [
    ("next", r"__NEXT_DATA__|__BUILD_MANIFEST|next/dist/"),
    ("nuxt", r"__NUXT__|\$nuxt"),
    ("sveltekit", r"__sveltekit"),
    ("angular", r"ng-version|ɵɵdefineComponent|platformBrowser\(\)"),
    ("vite", r"import\.meta\.(env|hot)|vite/modulepreload-polyfill|__vite__"),
    ("webpack", r"__webpack_require__|webpackChunk|webpackJsonp"),
]


def detect(scripts: list[tuple[str, str]]) -> str:
    """scripts: (url, text) of the app's own JS. Returns the most specific build tool found."""
    found: set[str] = set()
    for url, text in scripts:
        for name, pat in _URL_MARKERS:
            if re.search(pat, url):
                found.add(name)
        head = text[:400_000]
        for name, pat in _TEXT_MARKERS:
            if re.search(pat, head):
                found.add(name)
    for name in FRAMEWORKS:
        if name in found:
            return name
    return "plain"
