// Fixture for the code pattern scan (not real code): a Next.js-style file name with brackets,
// which must be read as a path, not a glob. Used by: tests/test_code_patterns.py.
export default function Page({ html }: { html: string }) {
  return <article dangerouslySetInnerHTML={{ __html: html }} />
}
