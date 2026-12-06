// Fixture for the code pattern scan (not real code): HTML put on the page from values.
// Uses: React (JSX). Used by: tests/test_code_patterns.py.
export function Note({ html, msg }) {
  const el = document.getElementById('note')
  el.innerHTML = msg
  el.innerHTML = '' // fine: constant
  return <div dangerouslySetInnerHTML={{ __html: html }} />
}
