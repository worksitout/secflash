"""SF-SPD accessibility codes (200). Lighthouse audits come in as speed.a11y.<audit>.
Uses: core.codes.model.
Used by: core.codes.speed.
"""

from core.codes.model import Code, Preset, Snippet


def _a11y(*ids: str) -> tuple[str, ...]:
    return tuple(f"speed.a11y.{i}" for i in ids)


SPEED_A11Y: list[Code] = [
    # 200 Accessibility
    Code(
        "SF-SPD-201",
        "Images without alt text",
        _a11y("image-alt", "input-image-alt", "role-img-alt"),
        preset=Preset(
            why="Screen readers read out the alt text; without it blind visitors hear the file "
            "name or nothing at all.",
            steps=(
                "Give every meaningful image a short alt describing it, and decorative "
                'images alt="".',
            ),
        ),
    ),
    Code(
        "SF-SPD-202",
        "Links without a name",
        _a11y("link-name"),
        preset=Preset(
            why="Screen readers announce links by their text. An icon-only link is announced as "
            "just 'link'.",
            steps=("Add text or an aria-label to each icon-only link.",),
        ),
    ),
    Code(
        "SF-SPD-203",
        "Buttons without a name",
        _a11y("button-name"),
        preset=Preset(
            why="Icon-only buttons are announced as just 'button', so blind visitors can't tell "
            "what they do. EU accessibility rules (EAA, since June 2025) expect named controls.",
            steps=('Add an aria-label to each icon-only button, e.g. aria-label="Open menu".',),
            snippet=Snippet("HTML", '<button aria-label="Open menu">…</button>'),
        ),
    ),
    Code(
        "SF-SPD-204",
        "Form fields without labels",
        _a11y("label", "select-name"),
        preset=Preset(
            why="Without a label, screen readers can't say what a field is for, and tapping the "
            "label doesn't focus the field.",
            steps=(
                "Give each field a <label for=...>, or an aria-label when there's no visible "
                "label.",
            ),
        ),
    ),
    Code(
        "SF-SPD-205",
        "Page has no language set",
        _a11y("html-has-lang", "html-lang-valid"),
        preset=Preset(
            why="Without a valid lang attribute, screen readers guess the language and may read "
            "the page with the wrong pronunciation, and browsers can't offer the right "
            "translation.",
            steps=(
                "Set lang on the <html> element to the page's language, e.g. <html "
                'lang="en">, using a valid code (en, de, hr, pt-BR).',
            ),
            examples=(
                Snippet(
                    "HTML",
                    '<html lang="en">',
                ),
                Snippet(
                    "Next.js (app/layout.tsx)",
                    '<html lang="en">\n  <body>{children}</body>\n</html>',
                ),
            ),
            refs=(
                (
                    "MDN: lang attribute",
                    "https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Global_attributes/lang",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-206",
        "Page has no title",
        _a11y("document-title"),
        preset=Preset(
            why="The title shows in the browser tab, bookmarks and search results, and it's the "
            "first thing a screen reader announces.",
            steps=("Give each page a short, unique <title> that says what the page is.",),
            examples=(
                Snippet(
                    "HTML",
                    "<title>Pricing | Acme</title>",
                ),
                Snippet(
                    "Next.js",
                    "export const metadata = { title: 'Pricing | Acme' }",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-207",
        "Text with too little contrast",
        _a11y("color-contrast"),
        preset=Preset(
            why="Low-contrast text is hard to read on phones outdoors and for people with "
            "weaker eyesight. Small text needs a contrast of at least 4.5:1.",
            steps=(
                "Darken (or lighten) the text named in the evidence until it reaches 4.5:1 "
                "against its background.",
            ),
        ),
    ),
    Code(
        "SF-SPD-208",
        "Headings out of order",
        _a11y("heading-order"),
        preset=Preset(
            why="Screen-reader users jump between headings to scan a page. Skipped levels (an "
            "h2 straight to an h4) make it look like something is missing.",
            steps=(
                "Use one h1 per page, then h2 for sections and h3 inside them, without skipping "
                "levels.",
                "Pick the level by structure and set the size with CSS.",
            ),
            refs=(("W3C: Headings", "https://www.w3.org/WAI/tutorials/page-structure/headings/"),),
        ),
    ),
    Code(
        "SF-SPD-209",
        "Zoom disabled",
        _a11y("meta-viewport"),
        preset=Preset(
            why="The viewport tag stops people from pinch-zooming (user-scalable=no or a low "
            "maximum-scale). People with low vision zoom to read.",
            steps=("Remove user-scalable=no and maximum-scale from the viewport meta tag.",),
            snippet=Snippet(
                "HTML",
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
            ),
            refs=(
                (
                    "Deque: meta-viewport",
                    "https://dequeuniversity.com/rules/axe/4.10/meta-viewport",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-210",
        "ARIA attributes used wrongly",
        _a11y(
            "aria-allowed-attr",
            "aria-allowed-role",
            "aria-command-name",
            "aria-conditional-attr",
            "aria-deprecated-role",
            "aria-dialog-name",
            "aria-hidden-body",
            "aria-hidden-focus",
            "aria-input-field-name",
            "aria-meter-name",
            "aria-progressbar-name",
            "aria-prohibited-attr",
            "aria-required-attr",
            "aria-required-children",
            "aria-required-parent",
            "aria-roles",
            "aria-text",
            "aria-toggle-field-name",
            "aria-tooltip-name",
            "aria-treeitem-name",
            "aria-valid-attr",
            "aria-valid-attr-value",
        ),
        preset=Preset(
            why="Wrong ARIA roles or attributes make screen readers announce elements wrongly "
            "or not at all. Bad ARIA is often worse than none.",
            steps=(
                "Prefer native elements (<button>, <a href>, <input>, <dialog>) over divs with "
                "roles.",
                "Fix each element in the evidence: drop attributes its role doesn't allow, add "
                "the required ones, and give dialogs, tooltips and progress bars a name.",
                'Never put aria-hidden="true" on something that can take keyboard focus.',
            ),
            refs=(
                (
                    "W3C: ARIA, read me first",
                    "https://www.w3.org/WAI/ARIA/apg/practices/read-me-first/",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-211",
        "Lists built wrongly",
        _a11y("list", "listitem", "definition-list", "dlitem"),
        preset=Preset(
            why="Screen readers announce a list and its length ('list, 5 items'). That breaks "
            "when a <ul> or <ol> holds anything but <li>, or an <li> sits outside a list.",
            steps=(
                "Put only <li> directly inside <ul> and <ol>, and only <dt>/<dd> groups inside "
                "<dl>.",
                "Move wrapper elements inside the <li>.",
            ),
            refs=(("Deque: list", "https://dequeuniversity.com/rules/axe/4.10/list"),),
        ),
    ),
    Code(
        "SF-SPD-212",
        "Tab order changed",
        _a11y("tabindex"),
        preset=Preset(
            why="A tabindex above 0 moves the element ahead of everything else, so keyboard "
            "users jump around the page in an odd order.",
            steps=(
                'Replace tabindex values above 0 with tabindex="0" (or remove them), and put '
                "the elements in the right order in the HTML instead.",
            ),
            refs=(("Deque: tabindex", "https://dequeuniversity.com/rules/axe/4.10/tabindex"),),
        ),
    ),
    Code(
        "SF-SPD-213",
        "Frames without a title",
        _a11y("frame-title"),
        preset=Preset(
            why="Screen readers announce an iframe by its title. Without one, a visitor can't "
            "tell a video from a map or a payment form.",
            steps=('Add a short title to every iframe, e.g. title="Product video".',),
            snippet=Snippet(
                "HTML",
                '<iframe src="https://player.example.com/123" title="Product video"></iframe>',
            ),
            refs=(
                ("Deque: frame-title", "https://dequeuniversity.com/rules/axe/4.10/frame-title"),
            ),
        ),
    ),
    Code(
        "SF-SPD-214",
        "Touch targets too small",
        _a11y("target-size"),
        preset=Preset(
            why="Small, crowded buttons and links are hard to tap on a phone, most of all for "
            "people with shaky hands. WCAG 2.2 asks for at least 24 by 24 CSS pixels, or enough "
            "space around smaller ones.",
            steps=(
                "Make each tap area at least 24 by 24 px with padding or min-width and "
                "min-height (44 by 44 is more comfortable).",
                "Add space between small targets that sit in a row.",
            ),
            snippet=Snippet(
                "CSS",
                ".icon-button { min-width: 44px; min-height: 44px; }",
            ),
            refs=(
                (
                    "W3C: Target Size (Minimum)",
                    "https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html",
                ),
                ("Deque: target-size", "https://dequeuniversity.com/rules/axe/4.10/target-size"),
            ),
        ),
    ),
    Code(
        "SF-SPD-215",
        "No main landmark",
        _a11y("landmark-one-main"),
        preset=Preset(
            why="Screen-reader users jump straight to the content through the <main> landmark. "
            "Without it they go through the header and menu on every page.",
            steps=("Wrap the page's main content in one <main> element.",),
            snippet=Snippet(
                "HTML",
                "<header>…</header>\n<main>…</main>\n<footer>…</footer>",
            ),
            refs=(
                (
                    "Deque: landmark-one-main",
                    "https://dequeuniversity.com/rules/axe/4.10/landmark-one-main",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-216",
        "Links only told apart by colour",
        _a11y("link-in-text-block"),
        preset=Preset(
            why="Links in a paragraph that differ from the text only by colour are invisible to "
            "many colour-blind visitors.",
            steps=(
                "Underline links in running text (the browser default), or give them another "
                "visual cue besides colour.",
            ),
            snippet=Snippet(
                "CSS",
                "p a { text-decoration: underline; }",
            ),
            refs=(
                (
                    "Deque: link-in-text-block",
                    "https://dequeuniversity.com/rules/axe/4.10/link-in-text-block",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-217",
        "Duplicate ids",
        _a11y("duplicate-id-aria"),
        preset=Preset(
            why="Labels and ARIA attributes point at elements by id. When two elements share "
            "one, the reference goes to the wrong element, and a field or control loses its "
            "name.",
            steps=(
                "Make every id used by label for=, aria-labelledby or aria-describedby unique "
                "on the page.",
                "In components that render more than once, generate the id (React useId) "
                "instead of hard-coding it.",
            ),
            examples=(
                Snippet(
                    "React",
                    "const id = useId()\n"
                    "<label htmlFor={id}>Email</label>\n"
                    '<input id={id} type="email" />',
                ),
            ),
            refs=(
                (
                    "Deque: duplicate-id-aria",
                    "https://dequeuniversity.com/rules/axe/4.10/duplicate-id-aria",
                ),
            ),
        ),
    ),
    Code(
        "SF-SPD-218",
        "Tables built wrongly",
        _a11y("td-headers-attr", "th-has-data-cells", "td-has-header", "table-duplicate-name"),
        preset=Preset(
            why="Screen readers read each data cell with its header. Missing or broken header "
            "links turn a table into a stream of unrelated values.",
            steps=(
                'Mark header cells with <th> and scope="col" or scope="row".',
                "Make headers= attributes point at <th> ids in the same table.",
                "Don't use tables for layout.",
            ),
            refs=(("W3C: Tables tutorial", "https://www.w3.org/WAI/tutorials/tables/"),),
        ),
    ),
    Code(
        "SF-SPD-219",
        "Skip link broken",
        _a11y("skip-link", "bypass"),
        preset=Preset(
            why="Keyboard and screen-reader users need a way past the header and menu on every "
            "page: a skip link, headings or landmarks. A skip link whose target doesn't exist "
            "does nothing.",
            steps=(
                'Add a "Skip to content" link as the first focusable element, pointing at the '
                "id of the main content.",
                "Check the target id exists on the page.",
            ),
            snippet=Snippet(
                "HTML",
                '<a href="#main" class="skip-link">Skip to content</a>\n…\n<main id="main">',
            ),
            refs=(
                (
                    "W3C: Bypass Blocks",
                    "https://www.w3.org/WAI/WCAG22/Understanding/bypass-blocks.html",
                ),
            ),
        ),
    ),
    Code("SF-SPD-299", "Other accessibility audit", ("speed.a11y.",), catch_all=True),
]
