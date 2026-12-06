// Renders the docs page "Check code as your agent writes it" at /docs/check-as-you-write (kept
// beside the MCP page's tests, since the docs folder belongs to the docs pages): it sits under
// Connecting after the pen-test page, names the files the MCP page's Set it up offers, says what
// is sent and kept, stays under 1,000 words and never says what SecFlash can't do; the MCP page's
// link for the chain goes to it.
// Uses: vitest, @testing-library/react, react-router, DocsPage, docs content, testCatalogue.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { DocsPage } from '@/pages/DocsPage'
import { DOC_GROUPS } from '@/pages/docs/content'
import { CHECK_AS_YOU_WRITE_PAGE } from '@/pages/docs/content/connecting/checkAsYouWrite'
import { catalogue } from './testCatalogue'

const words = () =>
  CHECK_AS_YOU_WRITE_PAGE.blocks
    .flatMap((b) => [
      b.title,
      ...(b.paras ?? []),
      ...(b.list ?? []),
      ...(b.steps ?? []),
      ...(b.defs ?? []).flat(),
      b.code ?? '',
      b.note?.text ?? '',
    ])
    .join(' ')

it('sits under Connecting and automation right after the pen-test page and is where the MCP page links', () => {
  const connecting = DOC_GROUPS.find((g) => g.label === 'Connecting and automation')
  const ids = connecting?.pages.map((p) => p.id) ?? []
  expect(ids.indexOf('check-as-you-write')).toBe(ids.indexOf('pen-test-chain') + 1)
  const chain = catalogue.chains.find((c) => c.id === 'write')
  expect(chain?.docs_path).toBe(`/docs/${CHECK_AS_YOU_WRITE_PAGE.id}`)
})

it('renders with the files to copy and what is sent', () => {
  render(
    <MemoryRouter initialEntries={['/docs/check-as-you-write']}>
      <Routes>
        <Route path="/docs/:pageId" element={<DocsPage />} />
      </Routes>
    </MemoryRouter>,
  )
  const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' })
  expect(within(crumbs).getByText('Connecting and automation')).toBeInTheDocument()
  expect(
    screen.getByRole('heading', { level: 1, name: 'Check code as your agent writes it' }),
  ).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: /What is sent, and what is kept/ })).toBeInTheDocument()
  const text = words()
  for (const file of [
    'CLAUDE.md',
    '.claude/settings.json',
    '.cursor/rules/secflash.mdc',
    'AGENTS.md',
    '.git/hooks/pre-commit',
  ]) {
    expect(text).toContain(file)
  }
  expect(text).toMatch(/never kept/)
  expect(text).toMatch(/OSV\.dev/)
})

it('stays under 1,000 words and never says what SecFlash can’t do', () => {
  const text = words()
  expect(text.split(/\s+/).length).toBeLessThan(1000)
  expect(text).not.toMatch(
    /SecFlash (?:can[’']t|cannot|does not|doesn[’']t)|not built|coming soon/i,
  )
})
