// Tests for the Issue page's layout: one card with a head band (code, severity, status, confidence,
// title, location), a strip of facts (the app as a link, first seen, last checked), sections with
// a hairline between them, and the evidence in one container with its data flow as a group, not
// a card. The page's actions stay in its Status section. An issue of the site content watch has
// "This change is ours" where Re-check is, but for the one the list decides. Its code's labels
// (OWASP, CWE, NIST SP 800-53) show as chips and one named line each.
// Uses: vitest, @testing-library/react, IssuePage. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import IssuePage from './IssuePage'

const FILE = 'src/routes/users.js'
const step = (kind: string, line: number) => ({ kind, file: FILE, line })

const issue = {
  id: 12,
  app_id: 1,
  app_name: 'Shop',
  code: 'SF-SEC-104',
  category: 'security',
  title: 'SQL built from input',
  location: `me/shop/${FILE}`,
  severity: 'critical',
  status: 'open',
  source: 'code_scan',
  check_id: 'code.pattern.sql',
  summary: 'A query is built from what the visitor sent.',
  fix: 'Use parameters.',
  confidence: 'strong',
  confidence_reason: 'The value reaches the query.',
  manual_fixed: false,
  first_seen: '2026-10-01T00:00:00Z',
  last_seen: '2026-10-02T00:00:00Z',
  github_issue: null,
  tracker_issue: null,
  evidence: {
    tool: 'opengrep',
    file: FILE,
    line: 16,
    link: `https://github.com/me/shop/blob/abc123def4567890/${FILE}#L16`,
    flows: [{ line: 16, steps: [step('source', 20), step('sink', 16)] }],
  },
}

const idle = { mutate: vi.fn(), isPending: false }
const accept = { mutate: vi.fn(), isPending: false }
let shown: typeof issue = issue
vi.mock('@/api/hooks', () => ({
  useIssue: () => ({ data: shown, isLoading: false }),
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useAcceptChange: () => accept,
  useScan: () => ({ data: undefined }),
  fetchIssue: vi.fn(),
}))
vi.mock('@/components/AssigneePicker', () => ({
  AssigneeSelect: () => <select aria-label="Assigned to" />,
}))
vi.mock('@/components/IssueTimeline', () => ({ IssueTimeline: () => <div data-timeline /> }))
vi.mock('@/components/SurfaceMapLink', () => ({ SurfaceMapLink: () => null }))

function show() {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={['/issues/12']}>
        <Routes>
          <Route path="/issues/:id" element={<IssuePage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('IssuePage', () => {
  beforeEach(() => {
    shown = issue
    accept.mutate.mockClear()
  })

  it('has the head band and the strip of facts on top of one card', () => {
    const { container } = show()
    const head = container.querySelector<HTMLElement>('[data-issue-head]')!
    expect(head).toHaveClass('bg-subhead', 'border-b')
    const order = ['SF-SEC-104', 'open', 'Strong', 'SQL built from input', `me/shop/${FILE}`]
    const at = order.map((t) => head.textContent!.indexOf(t))
    expect(at.every((n) => n >= 0)).toBe(true)
    expect([...at].sort((a, b) => a - b)).toEqual(at)
    expect(within(head).getByRole('heading', { level: 1, name: 'SQL built from input' })).toBeInTheDocument()
    expect(within(head).getByText(`me/shop/${FILE}`)).toHaveClass('font-mono')
    const strip = head.nextElementSibling as HTMLElement
    expect(strip).toHaveAttribute('data-issue-meta')
    expect(within(strip).getByRole('link', { name: 'Shop' })).toHaveAttribute(
      'href',
      '/apps/1/overview',
    )
    expect(strip.textContent).toMatch(/^Shop·First seen .+·Last checked /)
    // One card for the whole issue: the sections are not cards.
    const card = head.parentElement!
    expect(card).toHaveClass('surface', 'border')
    const body = strip.nextElementSibling as HTMLElement
    expect(body.className).toContain('[&>*+*]:border-t')
    for (const s of body.querySelectorAll(':scope > section')) expect(s).not.toHaveClass('border')
  })

  it('names its sections and keeps the actions in Status', () => {
    show()
    const titles = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)
    expect(titles).toEqual([
      'What it is and why it matters',
      'Labels',
      'Confidence',
      'How to fix',
      'Evidence',
      'Status',
      'Assigned to',
      'Timeline',
    ])
    const status = screen.getByRole('heading', { name: 'Status' }).closest('section')!
    for (const name of [/Mark as expected/, /Snooze/, /Ignore with reason/, /Re-check/])
      expect(within(status).getByRole('button', { name })).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Assigned to' })).toBeInTheDocument()
  })

  it("lists its code's OWASP, CWE and NIST SP 800-53 labels with their names", () => {
    shown = { ...issue, code: 'SF-SEC-101' }
    show()
    const labels = screen.getByRole('region', { name: 'Labels' })
    const chips = within(labels)
      .getAllByText(/^(OWASP|CWE-|NIST)/, { selector: 'a,span' })
      .map((c) => c.textContent)
    expect(chips).toEqual(['OWASP A04', 'CWE-319', 'NIST SC-8', 'NIST SC-8(1)'])
    const rows = within(labels)
      .getAllByRole('row')
      .map((r) => r.textContent)
    expect(rows).toContain('SC-8(1)Cryptographic ProtectionNIST SP 800-53 Rev. 5')
    expect(rows.some((r) => r.startsWith('CWE-319Cleartext Transmission'))).toBe(true)
    expect(labels.textContent).not.toMatch(/complian|certified/i)
  })

  it('has no Labels section for a code without labels', () => {
    shown = { ...issue, code: 'SF-SPD-110' }
    show()
    expect(screen.queryByRole('region', { name: 'Labels' })).toBeNull()
  })

  it('shows the evidence in one container, with the data flow as a group in it', () => {
    const { container } = show()
    const boxes = container.querySelectorAll('[data-evidence]')
    expect(boxes).toHaveLength(1)
    const box = boxes[0] as HTMLElement
    expect(box).toHaveClass('border', 'rounded-md', 'bg-well')
    expect(within(box).getByText('tool')).toBeInTheDocument()
    expect(within(box).getByText('opengrep')).toBeInTheDocument()
    // The flow reads as steps, not as its stored JSON, and has no box of its own.
    expect(within(box).queryByText('flows')).toBeNull()
    const flow = box.querySelector('[data-flow]') as HTMLElement
    expect(within(flow).getByText('Comes in')).toBeInTheDocument()
    for (const el of box.querySelectorAll('*')) {
      expect(el).not.toHaveClass('border')
      expect(el).not.toHaveClass('rounded-md')
    }
  })

  it('offers "This change is ours" on a site content watch issue, in place of Re-check', () => {
    const watch = { source: 'site_watch', code: 'SF-DET-604', evidence: {} as typeof issue.evidence }
    shown = { ...issue, ...watch, check_id: 'sitewatch.not_same_site' }
    show()
    const status = screen.getByRole('heading', { name: 'Status' }).closest('section')!
    expect(within(status).queryByRole('button', { name: /Re-check/ })).toBeNull()
    expect(within(status).getByRole('button', { name: /Mark as expected/ })).toBeInTheDocument()
    fireEvent.click(within(status).getByRole('button', { name: 'This change is ours' }))
    expect(accept.mutate).toHaveBeenCalledTimes(1)
  })

  it('has no such button on the issue the list decides, or on a closed one', () => {
    const watch = { source: 'site_watch', code: 'SF-DET-610', evidence: {} as typeof issue.evidence }
    shown = { ...issue, ...watch, check_id: 'sitewatch.listed' }
    const first = show()
    expect(screen.queryByRole('button', { name: 'This change is ours' })).toBeNull()
    expect(screen.queryByRole('button', { name: /Re-check/ })).toBeNull()
    first.unmount()
    shown = { ...issue, ...watch, check_id: 'sitewatch.not_same_site', status: 'expected' }
    show()
    expect(screen.queryByRole('button', { name: 'This change is ours' })).toBeNull()
  })
})
