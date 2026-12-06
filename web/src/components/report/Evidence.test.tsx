// Tests for readable evidence (report/evidenceFormat, report/Evidence) with rows from the real-shaped
// fixture: human labels and units, fix_prompt and internal keys hidden, framework as "Built with",
// long values in their own wrapping, scrolling block with Copy, the raw view behind "Show raw",
// the one bordered container with nothing boxed inside it, and Copy fix prompt copying the check's
// own prompt.
// Uses: vitest, @testing-library/react, report (Evidence, evidenceFormat, FindingBody), fixtures.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { ReportData, Row } from '@/api/report'
import { EvidenceBlock } from './Evidence'
import { bytes, formatEvidence, ms, pct, rawEvidence } from './evidenceFormat'
import { fixPrompt } from './FindingBody'
import large from './fixtures/large.json'
import { allRows } from './util'

const rows = allRows(large as unknown as ReportData).map((x) => x.row)
const row = (code: string) => rows.find((r) => r.code === code)!
const facts = (r: Row) => Object.fromEntries(formatEvidence(r).facts.map((f) => [f.label, f.value]))

describe('Evidence', () => {
  it('formats units', () => {
    expect(bytes(1782)).toBe('1.8 KB')
    expect(bytes(512)).toBe('512 B')
    expect(pct(0.163)).toBe('16%')
    expect(ms(283)).toBe('283 ms')
    expect(ms(3751)).toBe('3.8 s')
  })

  it('labels the minified-bundle evidence and hides internal keys', () => {
    const r = row('SF-EXP-102')
    const f = facts(r)
    expect(f).toMatchObject({
      Size: '1.8 KB',
      'Average line length': '44.5 characters',
      Whitespace: '16%',
      'Built with': 'Next.js',
      'Files found': '1',
    })
    const all = JSON.stringify(formatEvidence(r))
    expect(all).not.toContain('fix_prompt')
    expect(all).not.toContain('Make this change in the codebase')
    expect(all).not.toContain('avg_line')
    expect(rawEvidence(r)).not.toContain('fix_prompt')
    expect(rawEvidence(r)).toContain('"avg_line": 44.5')
  })

  it('puts long values in a wrapping, scrolling block with Copy, and raw behind a toggle', async () => {
    const r = row('SF-SPD-501')
    render(<EvidenceBlock row={r} />)
    const samples = screen.getByText('Sample responses').closest('[data-evidence-block]')!
    const pre = samples.querySelector('pre')!
    expect(pre).toHaveClass('whitespace-pre-wrap', 'max-h-64', 'overflow-auto')
    expect(pre.className).toContain('[overflow-wrap:anywhere]')
    expect(
      within(samples as HTMLElement).getByRole('button', { name: 'Copy Sample responses' }),
    ).toBeInTheDocument()
    expect(screen.getByText('Responses by status')).toBeInTheDocument()
    expect(screen.getByText('200 ×27 · 403 ×12')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show raw' }))
    expect(screen.getByText(/"first_blocked_at": 27/)).toBeInTheDocument()
  })

  it('sits in one bordered container, with the raw toggle in it and nothing boxed inside', async () => {
    const { container } = render(<EvidenceBlock row={row('SF-SPD-501')} flat />)
    const boxes = container.querySelectorAll('[data-evidence]')
    expect(boxes).toHaveLength(1)
    const box = boxes[0] as HTMLElement
    expect(box).toHaveClass('border', 'border-line', 'rounded-md', 'bg-well')
    // The title and the toggle are the container's first row.
    const head = box.firstElementChild as HTMLElement
    expect(within(head).getByRole('heading', { name: 'Evidence' })).toBeInTheDocument()
    expect(head.lastElementChild).toContainElement(screen.getByRole('button', { name: 'Show raw' }))
    // Facts are a label-and-value list; long values are rows under it, divided by hairlines.
    const facts = box.querySelector('dl[data-evidence-facts]')!
    expect(facts.className).toContain('grid-cols-[11rem_minmax(0,1fr)]')
    expect(facts.querySelectorAll('dt').length).toBeGreaterThan(0)
    expect(facts.querySelectorAll('dt').length).toBe(facts.querySelectorAll('dd').length)
    expect(facts.parentElement!.className).toContain('[&>*+*]:border-t')
    expect(box.querySelectorAll('[data-evidence-block]').length).toBeGreaterThan(0)
    for (const el of box.querySelectorAll('*')) {
      expect(el).not.toHaveClass('border')
      expect(el).not.toHaveClass('rounded-md')
    }
    // Raw replaces the list inside the same container.
    await userEvent.click(screen.getByRole('button', { name: 'Show raw' }))
    expect(container.querySelectorAll('[data-evidence]')).toHaveLength(1)
    expect(box.querySelector('dl')).toBeNull()
    expect(within(box).getByText(/"first_blocked_at": 27/)).toBeInTheDocument()
    expect(within(box).getByRole('button', { name: 'Show readable' })).toBeInTheDocument()
  })

  it('shows a path in mono and lets it wrap', () => {
    const r = {
      evidence: { lockfile: 'upload/yarn.lock', ecosystem: 'npm' },
      check_id: 'deps.osv',
      source: 'deps',
      locations: [],
      count: 1,
    }
    render(<EvidenceBlock row={r} flat />)
    const path = screen.getByText('upload/yarn.lock')
    expect(path).toHaveClass('font-mono')
    expect(path.className).toContain('[overflow-wrap:anywhere]')
    expect(screen.getByText('npm')).not.toHaveClass('font-mono')
  })

  it('is the one card of its block in the printed report', () => {
    const { container } = render(<EvidenceBlock row={row('SF-SPD-501')} />)
    const box = container.querySelector('[data-evidence]') as HTMLElement
    expect(box).toHaveClass('border', 'bg-card')
    for (const el of box.querySelectorAll('*')) expect(el).not.toHaveClass('border')
  })

  it('shows speed numbers in their unit', () => {
    expect(facts(row('SF-SPD-101'))).toMatchObject({
      Measured: '283 ms',
      'Good at or below': '200 ms',
      'By device': 'Mobile 283 ms · Desktop 415 ms',
    })
  })

  it('copies the check’s own fix prompt, not one with the evidence dump', () => {
    const r = row('SF-EXP-102')
    const p = fixPrompt(r, 'https://example-shop.com')
    expect(p).toMatch(/^SecFlash \(RE exposure check\) found: Production JavaScript/)
    expect(p).toContain('SecFlash code SF-EXP-102')
    expect(p).not.toContain('avg_line')
  })

  it('never shows fix_prompt inside an open finding', async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <EvidenceBlock row={row('SF-EXP-201')} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(document.body).not.toHaveTextContent('fix_prompt')
    expect(document.body).not.toHaveTextContent('Make this change in the codebase')
    expect(screen.getByText('Routes found')).toBeInTheDocument()
  })
})
