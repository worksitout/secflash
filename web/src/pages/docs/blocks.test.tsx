// Tests for the docs block types added with the drafts: a body of parts shown in their order, a
// table with a header row, a closed accordion (fold) that opens on a click or when the address
// names it and stays out of the TOC and the numbering, glossary rows with anchors, and the inline
// marks (bold, `code`, [[glossary word]], [link](/docs/page#id)).
// Uses: vitest, @testing-library/react, react-router, DocsArticle, DocsToc, content, inline.
// Used by: vitest.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import { DocsArticle } from './DocsArticle'
import { DocsToc } from './DocsToc'
import { type DocPage, blockNumbers, pageWords, plainText } from './content'
import { inlineParts } from './inline'

const page: DocPage = {
  id: 'test',
  label: 'Test page',
  summary: 'A page with every block type.',
  blocks: [
    {
      id: 'install',
      title: 'Install',
      level: 2,
      body: [
        { p: 'First the command.' },
        { code: 'sudo ./install.sh' },
        { p: 'Then open **Set up SecFlash**.' },
        { steps: ['Make the account.', 'Save the codes.'] },
      ],
    },
    {
      id: 'kinds',
      title: 'Kinds',
      level: 2,
      table: { head: ['Choice', 'What it adds'], rows: [['**Repo zip**', 'Code not on GitHub.']] },
    },
    { id: 'github', title: 'GitHub', level: 3, fold: true, paras: ['Make a fine-grained token.'] },
    { id: 'gitlab', title: 'GitLab', level: 3, fold: true, paras: ['Make a project token.'] },
    { id: 'after', title: 'After', level: 2, paras: ['Done.'] },
    { id: 'letter-s', title: 'S', level: 2, defs: [['SSH key', 'A key file.']], defIds: true },
  ],
}

function renderAt(entry = '/docs/test') {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <DocsArticle page={page} />
    </MemoryRouter>,
  )
}

describe('a body of parts', () => {
  it('shows paragraphs, code and steps in the order given', () => {
    const { container } = renderAt()
    const section = container.querySelector('#install')!.closest('section')!
    const text = section.textContent ?? ''
    const order = ['First the command.', 'sudo ./install.sh', 'Then open', 'Make the account.']
    const at = order.map((t) => text.indexOf(t))
    expect(at.every((i) => i >= 0)).toBe(true)
    expect([...at].sort((a, b) => a - b)).toEqual(at)
    expect(within(section).getByText('Set up SecFlash').tagName).toBe('STRONG')
  })
})

describe('a table', () => {
  it('has a header row and one row per entry', () => {
    renderAt()
    const table = screen.getByRole('table')
    expect(
      within(table)
        .getAllByRole('columnheader')
        .map((h) => h.textContent),
    ).toEqual(['Choice', 'What it adds'])
    expect(within(table).getByRole('cell', { name: 'Repo zip' })).toBeInTheDocument()
  })
})

describe('an accordion', () => {
  it('is closed until clicked, and opens on a click', () => {
    renderAt()
    const button = screen.getByRole('button', { name: 'GitHub' })
    expect(button).toHaveAttribute('aria-expanded', 'false')
    expect(document.getElementById('github-body')).toHaveAttribute('hidden')
    fireEvent.click(button)
    expect(button).toHaveAttribute('aria-expanded', 'true')
    expect(document.getElementById('github-body')).not.toHaveAttribute('hidden')
  })

  it('opens when the address names it', () => {
    renderAt('/docs/test#gitlab')
    expect(screen.getByRole('button', { name: 'GitLab' })).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByRole('button', { name: 'GitHub' })).toHaveAttribute('aria-expanded', 'false')
  })

  it('has no number and stays out of the TOC', () => {
    expect(blockNumbers(page.blocks)).toEqual({
      install: '1',
      kinds: '2',
      after: '3',
      'letter-s': '4',
    })
    render(<DocsToc blocks={page.blocks} activeId={null} onJump={() => {}} />)
    expect(screen.queryByRole('button', { name: /GitHub/ })).toBeNull()
    expect(screen.getByRole('button', { name: /After/ })).toBeInTheDocument()
  })
})

describe('glossary rows', () => {
  it('carry the word as an anchor', () => {
    renderAt()
    expect(document.getElementById('ssh-key')).toHaveTextContent('A key file.')
  })
})

describe('inline marks', () => {
  it('splits bold, code, glossary words and docs links', () => {
    const parts = inlineParts(
      'Press **Re-check**, run `ufw status`, add an [[A record|the record]] and read [Scope](/docs/scope#pages).',
    )
    expect(parts.filter((p) => p.kind !== 'text')).toEqual([
      { kind: 'bold', text: 'Re-check' },
      { kind: 'code', text: 'ufw status' },
      { kind: 'term', text: 'the record', target: 'A record' },
      { kind: 'link', text: 'Scope', target: '/docs/scope#pages' },
    ])
  })

  it('renders a glossary word as a link to its entry with its meaning on hover', () => {
    render(
      <MemoryRouter>
        <DocsArticle
          page={{ ...page, blocks: [{ id: 'a', title: 'A', level: 2, paras: ['Over [[SSH]].'] }] }}
        />
      </MemoryRouter>,
    )
    const link = screen.getByRole('link', { name: 'SSH' })
    expect(link.getAttribute('href')).toMatch(/^\/docs\/glossary(-2)?#ssh$/)
    expect(link.getAttribute('title')).toMatch(/^SSH: The protocol/)
  })

  it('counts and checks the words a reader reads, without the marks', () => {
    expect(
      plainText('Open **Settings**, see [[A record|the record]] and [Scope](/docs/scope).'),
    ).toBe('Open Settings, see the record and Scope.')
    expect(pageWords({ ...page, blocks: [] })).toBe(8)
  })
})
