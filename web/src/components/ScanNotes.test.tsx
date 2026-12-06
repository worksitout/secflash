// Tests for what a code scan could not read, on screen: the Security page's Code section and the
// report's Code subgroup each show one attention strip per sentence, and nothing at all when the
// scan read everything.
// Uses: vitest, @testing-library/react, ScanNotes, CodeSection, report/Subgroup. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { Sub } from '@/api/report'
import type { App, Finding } from '@/api/types'
import { Subgroup } from '@/components/report/Subgroup'
import { CodeSection } from '@/pages/app/CodeSection'
import { ScanNotes } from './ScanNotes'

vi.mock('@/components/IssueList', () => ({
  IssueList: ({ emptyText }: { items?: Finding[]; emptyText: string }) => <div>{emptyText}</div>,
}))

const RUBY =
  "412 Ruby files were not checked for risky code patterns: SecFlash's pattern checks don't read Ruby yet."
const CAP =
  'Only the first 6,000 JavaScript/TypeScript files were checked for risky code patterns; the other 1,240 were left out.'

const app = { id: 4, name: 'Shop', url: null, host: null, repo: 'me/shop', upload_kind: null } as App
const sub = (notes?: string[]): Sub => ({
  number: 700,
  name: 'Code',
  range: 'SF-SEC-700–799',
  lighthouse: null,
  note: null,
  ran: true,
  outcome: null,
  rows: [],
  passed: [],
  notes,
  empty: 'Nothing found.',
})

const strips = (root: HTMLElement) =>
  [...root.querySelectorAll('[data-scan-notes] [data-strip]')].map((el) => el.textContent)

describe('what a code scan could not read', () => {
  it('is one attention strip per sentence', () => {
    const { container } = render(<ScanNotes notes={[RUBY, CAP]} />)
    expect(strips(container)).toEqual([RUBY, CAP])
    for (const el of container.querySelectorAll('[data-strip]'))
      expect(el).toHaveAttribute('data-tone', 'attention')
  })

  it('renders nothing when everything was read', () => {
    for (const notes of [[], undefined, null]) {
      const { container } = render(<ScanNotes notes={notes} />)
      expect(container).toBeEmptyDOMElement()
    }
  })

  it('shows on the Code section of the Security page, and not when all was read', () => {
    const show = (notes?: string[]) =>
      render(
        <MemoryRouter>
          <CodeSection app={app} items={[]} loading={false} query={[]} search="" notes={notes} />
        </MemoryRouter>,
      )
    const withNotes = show([RUBY, CAP])
    expect(strips(withNotes.container)).toEqual([RUBY, CAP])
    withNotes.unmount()
    const without = show([])
    expect(without.container.querySelector('[data-scan-notes]')).toBeNull()
    expect(screen.queryByText(/not checked for risky code patterns/)).toBeNull()
  })

  it('shows in the report’s Code subgroup, and not when all was read', () => {
    const show = (s: Sub) =>
      render(
        <MemoryRouter>
          <Subgroup sub={s} appId={4} anchors clean={false} />
        </MemoryRouter>,
      )
    const withNotes = show(sub([CAP]))
    expect(strips(withNotes.container)).toEqual([CAP])
    withNotes.unmount()
    for (const s of [sub([]), sub(undefined)]) {
      const view = show(s)
      expect(view.container.querySelector('[data-scan-notes]')).toBeNull()
      view.unmount()
    }
  })
})
