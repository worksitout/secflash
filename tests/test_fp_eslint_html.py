"""sf/html-from-values skips constants, string literals and sanitized values, and still reports
raw values.

Uses: worker.jobs.code_patterns.tools.run_eslint (needs node and `npm ci` in
infra/code-patterns/eslint). Used by: pytest.
"""

import shutil
from pathlib import Path

import pytest

from worker.jobs.code_patterns import tools

needs_eslint = pytest.mark.skipif(
    shutil.which("node") is None or tools.eslint_runner() is None,
    reason="node or the ESLint runner (npm ci in infra/code-patterns/eslint) not installed",
)

SRC = """\
const ICON_HTML = '<b>x</b>'
function f(el, user, cfg) {
  el.innerHTML = user.bio // HIT
  el.innerHTML = ICON_HTML
  el.innerHTML = cfg.ICON_HTML
  el.innerHTML = '<i>static</i>'
  el.innerHTML = sanitizeHtml(user.bio)
  el.innerHTML = DOMPurify.sanitize(user.bio)
  el.innerHTML = escapeHtml(user.name)
  el.innerHTML = `<p>${escapeHtml(user.name)}</p>`
  el.innerHTML = '<p>' + sanitize(user.name) + '</p>'
  el.innerHTML = `<p>${user.name}</p>` // HIT
  el.innerHTML = '<p>' + user.name // HIT
  document.write(user.html) // HIT
  document.write(ICON_HTML)
  el.insertAdjacentHTML('beforeend', user.html) // HIT
  el.insertAdjacentHTML('beforeend', DOMPurify.sanitize(user.html))
}
"""


# Sanitizers and escapers by name, a value sanitized one step earlier, the element's own content,
# an imported icon file, a list of escaped parts, JSON of constants and a <style> element; each
# next to a twin that only looks like it.
NAMES = """\
import closeIcon from './icons/close.svg'
import helpText from './help.txt'
const LIMITS = { rows: 20, modes: ['list', 'grid'] }
function show(el, user, items, opts) {
  el.innerHTML = toSafeHTML(user.bio)
  el.innerHTML = renderSafeHtml(user.bio) || ''
  el.innerHTML = he.encode(user.name)
  el.innerHTML = _.escape(user.name)
  el.innerHTML = htmlEscape(user.name)
  el.innerHTML = encodeHTML(user.name)
  el.innerHTML = filterXSS(user.bio)
  el.innerHTML = sanitise(user.bio)
  const clean = purifyHtml(user.bio)
  el.innerHTML = clean.replaceAll('<p>', '<p class="tight">').trim()
  el.innerHTML = el.innerHTML.replace(/<br>/gi, '')
  el.innerHTML = closeIcon
  el.innerHTML = items.map((item) => `<li>${escapeHtml(item)}</li>`).join('')
  el.innerHTML = items.map((item) => { return '<li>' + escapeHtml(item) + '</li>' }).join('')
  el.innerHTML = ['<b>', escapeHtml(user.name), '</b>'].join('')
  el.innerHTML = JSON.stringify(LIMITS)
  el.innerHTML = JSON.stringify({ rows: 20, nested: [1, 'two'] })
  const sheet = document.createElement('style')
  sheet.innerHTML = opts.css
  el.innerHTML = toUnsafeHTML(user.bio) // HIT
  el.innerHTML = unescapeHtml(user.bio) // HIT
  el.innerHTML = escapeRegExp(user.name) // HIT
  el.innerHTML = CSS.escape(user.name) // HIT
  el.innerHTML = codec.encode(user.name) // HIT
  el.innerHTML = isSafe(user.bio) ? user.bio : '' // HIT
  el.innerHTML = clean.replace('<p>', user.tag) // HIT
  el.innerHTML = other.innerHTML // HIT
  el.innerHTML = el.textContent // HIT
  el.innerHTML = helpText // HIT
  el.innerHTML = items.map((item) => `<li>${item}</li>`).join('') // HIT
  el.innerHTML = items.map((item) => `<li>${escapeHtml(item)}</li>`).join(user.sep) // HIT
  el.innerHTML = JSON.stringify(user) // HIT
  el.innerHTML = JSON.stringify({ rows: 20, name: user.name }) // HIT
  const box = document.createElement('div')
  box.innerHTML = opts.css // HIT
}
"""

# React: a sanitizer's output passed straight in, and through a component only this file uses.
JSX = """\
export function Card({ note, raw }) {
  const safeNote = toSafeHTML(note)
  const Styled = ({ html }) => (
    <p dangerouslySetInnerHTML={{ __html: html.replaceAll('<li>', '<li class="row">') }} />
  )
  const Loose = ({ html }) => <p dangerouslySetInnerHTML={{ __html: html }} /> // HIT
  const Spread = ({ html }) => <p dangerouslySetInnerHTML={{ __html: html }} /> // HIT
  const more = { html: raw }
  return (
    <div>
      <div dangerouslySetInnerHTML={{ __html: toSafeHTML(note) }} />
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(note) || '' }} />
      <script dangerouslySetInnerHTML={{ __html: JSON.stringify({ v: 1 }) }} />
      <Styled html={safeNote} />
      <Styled html={sanitizeHtml(raw)} />
      <Loose html={safeNote} />
      <Loose html={raw} />
      <Spread {...more} />
      <div dangerouslySetInnerHTML={{ __html: note }} /> // HIT
      <script dangerouslySetInnerHTML={{ __html: JSON.stringify({ note }) }} /> // HIT
      <style dangerouslySetInnerHTML={{ __html: raw }} /> // HIT
    </div>
  )
}
export const Shared = ({ html }) => <p dangerouslySetInnerHTML={{ __html: html }} /> // HIT
"""


def _html_lines(tmp_path: Path, name: str, text: str) -> tuple[set[int], set[int]]:
    """(lines marked HIT, lines sf/html-from-values reported) for one source file."""
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")
    res = tools.run_eslint(repo, [name], tmp_path)
    assert res is not None and not res.unread
    want = {i for i, line in enumerate(text.splitlines(), 1) if line.endswith("// HIT")}
    return want, {h.line for h in res.hits if h.rule == "sf/html-from-values"}


@needs_eslint
def test_constants_and_sanitized_values_are_not_reported(tmp_path: Path) -> None:
    want, got = _html_lines(tmp_path, "a.js", SRC)
    assert got == want and len(want) == 5


@needs_eslint
def test_sanitizers_by_name_and_harmless_shapes_are_quiet_their_twins_are_not(
    tmp_path: Path,
) -> None:
    want, got = _html_lines(tmp_path, "names.js", NAMES)
    assert got - want == set(), "reported, but harmless"
    assert want - got == set(), "dangerous, but not reported"
    assert len(want) == 15


@needs_eslint
def test_sanitized_html_in_react_also_through_a_local_component(tmp_path: Path) -> None:
    want, got = _html_lines(tmp_path, "Card.jsx", JSX)
    assert got - want == set(), "reported, but harmless"
    assert want - got == set(), "dangerous, but not reported"
    assert len(want) == 6


@needs_eslint
def test_bidi_characters_inside_a_regex_are_info(tmp_path: Path) -> None:
    bidi = "\u202e"
    lines = [
        "const strip = (s) => s.replace(/[" + bidi + "\\u2066]/g, '')",  # in a regex
        "const sneaky = 'user" + bidi + "admin'",  # in a string
    ]
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "b.js").write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = tools.run_eslint(repo, ["b.js"], tmp_path)
    assert res is not None
    got = {(h.rule, h.line) for h in res.hits}
    assert got == {("sf/bidi-in-regex", 1), ("security/detect-bidi-characters", 2)}
