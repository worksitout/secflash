// Tests for the mark on issue rows that have a data path: it shows on a row whose evidence holds
// flows and on no other, as an icon with a label and hover text and no words; malformed flows
// don't count.
// Uses: vitest, @testing-library/react, FlowMark, IssueList. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { Finding } from '@/api/types'
import { FLOW_MARK, FlowMark } from './FlowMark'
import { IssueList } from './IssueList'

vi.mock('@/api/hooks-issues', () => ({
  useBulkIssues: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-team', () => ({
  usePeople: () => ({ data: [] }),
  useAssign: () => ({ mutate: vi.fn(), isPending: false }),
}))

const FLOWS = [
  {
    line: 21,
    steps: [
      { kind: 'source', file: 'app/views.py', line: 12 },
      { kind: 'sink', file: 'app/views.py', line: 21 },
    ],
  },
]

const issue = (id: number, evidence: Record<string, unknown>) =>
  ({
    id,
    app_id: 1,
    title: `Issue ${id}`,
    location: 'app/views.py:21',
    severity: 'medium',
    status: 'open',
    source: 'opengrep',
    manual_fixed: false,
    evidence,
    first_seen: '2026-10-01T00:00:00Z',
  }) as unknown as Finding

describe('FlowMark', () => {
  it('marks the issue rows that have a data path, and no other', () => {
    render(
      <MemoryRouter>
        <IssueList
          items={[issue(1, { file: 'app/views.py', flows: FLOWS }), issue(2, {})]}
          loading={false}
          emptyText=""
        />
      </MemoryRouter>,
    )
    const marks = screen.getAllByRole('img', { name: FLOW_MARK })
    expect(marks).toHaveLength(1)
    expect(marks[0]).toHaveAttribute('title', 'Path traced from input')
    expect(marks[0]).toHaveTextContent('')
    // It sits on the first row: after its title, before the next row's.
    const after = (a: Element, b: Element) =>
      Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING)
    expect(after(screen.getByText('Issue 1'), marks[0])).toBe(true)
    expect(after(marks[0], screen.getByText('Issue 2'))).toBe(true)
  })

  it('shows nothing for evidence with no usable flow', () => {
    const { container } = render(
      <>
        <FlowMark evidence={undefined} />
        <FlowMark evidence={{ flows: [] }} />
        <FlowMark evidence={{ flows: [{ line: 3, steps: [{ kind: 'nope' }] }] }} />
      </>,
    )
    expect(container).toBeEmptyDOMElement()
  })
})
