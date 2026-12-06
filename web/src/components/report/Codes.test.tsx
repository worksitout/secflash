// Tests for code chips and the Issue codes docs page: a finding's code chip explains itself on focus
// with one sentence and a "More about this code" link to its anchor, and a click opens the code
// panel (full guide, stack tabs with Copy, references, Open in docs; Esc closes it and focus goes
// back to the chip, the row stays shut); the About the codes list links
// each range with a tooltip; the docs page lists every code from lib/issueCodes with an anchor and
// marks the one in the address. OWASP: the chip in an open finding, the report's OWASP line, the
// docs page's OWASP column and section.
// Uses: vitest, @testing-library/react, pages (ReportPage, DocsPage), lib/issueCodes, fixtures.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { ReportData } from '@/api/report'
import { CodeChip } from '@/components/report/Codes'
import { ISSUE_CODES, OWASP_TITLE, codeInfo, owaspInfo } from '@/lib/issueCodes'
import { DocsPage } from '@/pages/DocsPage'
import { ReportBody } from '@/pages/reports/ReportPage'
import full from './fixtures/full.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
  useSpeedPages: () => ({ data: undefined }),
}))

describe('Code chips and the Issue codes page', { timeout: 30000 }, () => {
  it('explains a finding’s code on focus, with a link to the docs', async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ReportBody r={full as unknown as ReportData} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    const row = document.getElementById('f-SF-SEC-104')!
    const chip = row.querySelector<HTMLAnchorElement>('[data-code-chip]')!
    expect(chip).toHaveAttribute('href', '/docs/issue-codes#SF-SEC-104')
    expect(chip).toHaveAttribute('aria-haspopup', 'dialog')
    act(() => chip.focus())
    const tip = await screen.findByRole('tooltip')
    expect(tip).toHaveTextContent(codeInfo('SF-SEC-104')!.meaning)
    expect(within(tip).getByRole('link', { name: 'More about this code' })).toHaveAttribute(
      'href',
      '/docs/issue-codes#SF-SEC-104',
    )
    // The row still opens from its button (the chip is beside it, not inside).
    expect(within(row).getAllByRole('button')[0]).toHaveAttribute('aria-expanded', 'false')
    // About the codes: each range links to its place on the docs page.
    const range = screen.getByRole('link', { name: /300s Firewall and hosting/ })
    expect(range).toHaveAttribute('href', '/docs/issue-codes#range-SEC-300')
  })

  it('opens the code panel from a chip and closes it with Esc', async () => {
    const user = userEvent.setup()
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ReportBody r={full as unknown as ReportData} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    // A chip off the rows (Fix first): a row's own chip opens the row's panel instead.
    const row = document.getElementById('f-SF-SEC-104')!
    const chip = [...document.querySelectorAll<HTMLAnchorElement>('[data-code-chip]')].find(
      (c) => c.textContent === 'SF-SEC-104' && !c.closest('[data-finding-row]'),
    )!
    await user.click(chip)
    const sheet = await screen.findByRole('dialog', { name: codeInfo('SF-SEC-104')!.name })
    const info = codeInfo('SF-SEC-104')!
    expect(sheet).toHaveTextContent(info.meaning)
    expect(sheet).toHaveTextContent(info.steps[0])
    expect(within(sheet).getByText('When it may not be a problem')).toBeInTheDocument()
    expect(sheet).toHaveTextContent(info.false_alarm)
    expect(
      within(sheet).getByRole('link', { name: /OWASP: Content Security Policy/ }),
    ).toHaveAttribute(
      'href',
      'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
    )
    expect(within(sheet).getByRole('link', { name: 'Open in docs' })).toHaveAttribute(
      'href',
      '/docs/issue-codes#SF-SEC-104',
    )
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(chip).toHaveFocus()
    // Opening the panel didn't open the row behind it.
    expect(within(row).getAllByRole('button')[0]).toHaveAttribute('aria-expanded', 'false')
  })

  it('shows the fix per stack in tabs with a Copy button', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <CodeChip code="SF-SEC-101" />
      </MemoryRouter>,
    )
    await user.click(screen.getByRole('link', { name: 'SF-SEC-101' }))
    const sheet = await screen.findByRole('dialog')
    const tabs = within(sheet).getAllByRole('tab')
    expect(tabs.map((t) => t.textContent)).toEqual(
      expect.arrayContaining(['nginx', 'Caddy', 'Apache', 'vercel.json', 'Netlify _headers']),
    )
    await user.click(within(sheet).getByRole('tab', { name: 'Caddy' }))
    const panel = within(sheet).getByRole('tabpanel')
    expect(panel).toHaveTextContent('header Strict-Transport-Security')
    expect(within(panel).getByRole('button', { name: 'Copy' })).toBeInTheDocument()
  })

  it('lists every code with an anchor and marks the one in the address', () => {
    render(
      <MemoryRouter initialEntries={['/docs/issue-codes#SF-SEC-307']}>
        <Routes>
          <Route path="/docs/:pageId" element={<DocsPage />} />
        </Routes>
      </MemoryRouter>,
    )
    expect(document.querySelectorAll('article[data-code]')).toHaveLength(ISSUE_CODES.length)
    const sec307 = document.getElementById('SF-SEC-307')!
    expect(sec307).toHaveAttribute('aria-current', 'location')
    expect(sec307).toHaveTextContent('Nuclei template matched')
    const csp = document.getElementById('SF-SEC-104')!
    expect(within(csp).getByText('How to fix')).toBeInTheDocument()
    // The new fields: the fix per stack, a false-alarm note and references.
    const hsts = document.getElementById('SF-SEC-101')!
    expect(within(hsts).getByRole('tab', { name: 'nginx' })).toBeInTheDocument()
    expect(within(hsts).getByRole('link', { name: /RFC 6797/ })).toHaveAttribute(
      'href',
      'https://www.rfc-editor.org/rfc/rfc6797',
    )
    expect(within(csp).getByText(/Might be a false alarm/)).toBeInTheDocument()
  })

  it('shows a finding’s OWASP category as a chip and the report’s OWASP line', async () => {
    // The fixture predates the labels: give every row its code's, as the API does.
    const r = structuredClone(full) as unknown as ReportData & Record<string, unknown>
    const label = (o: unknown): void => {
      if (Array.isArray(o)) return o.forEach(label)
      if (!o || typeof o !== 'object') return
      const rec = o as Record<string, unknown>
      if (typeof rec.code === 'string' && Array.isArray(rec.finding_ids)) {
        rec.owasp = codeInfo(rec.code)?.owasp ?? []
        rec.cwe = codeInfo(rec.code)?.cwe ?? []
      }
      Object.values(rec).forEach(label)
    }
    label(r)
    r.owasp = {
      title: OWASP_TITLE,
      categories: [{ ...owaspInfo('A02')!, count: 3 }],
    }
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ReportBody r={r} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    const line = document.querySelector<HTMLElement>('[data-owasp-line]')!
    expect(line).toHaveTextContent('OWASP Top 10:2025')
    expect(within(line).getByRole('link')).toHaveTextContent(/A02\s*Security Misconfiguration\s*3/)
    expect(within(line).getByRole('link')).toHaveAttribute(
      'href',
      `/issues?app=${r.app.id}&owasp=A02&from=app`,
    )

    const row = document.getElementById('f-SF-SEC-104')!
    await userEvent.click(within(row).getAllByRole('button')[0])
    const sheet = await screen.findByRole('dialog')
    const chip = sheet.querySelector<HTMLAnchorElement>('[data-owasp-chip]')!
    expect(chip).toHaveTextContent('OWASP A02')
    expect(chip).toHaveAttribute('href', owaspInfo('A02')!.url)
    expect(chip).toHaveAttribute('target', '_blank')
    act(() => chip.focus())
    const tip = await screen.findByRole('tooltip')
    expect(tip).toHaveTextContent('A02:2025 Security Misconfiguration')
    expect(tip).toHaveTextContent('not an OWASP audit')
    expect(tip).toHaveTextContent('CWE-693')
  })

  it('docs: an OWASP column per code and the OWASP Top 10 section', () => {
    render(
      <MemoryRouter initialEntries={['/docs/issue-codes']}>
        <Routes>
          <Route path="/docs/:pageId" element={<DocsPage />} />
        </Routes>
      </MemoryRouter>,
    )
    const sqli = document.getElementById('SF-SEC-601')!
    expect(within(sqli).getByText('OWASP A05')).toBeInTheDocument()
    expect(within(document.getElementById('SF-SEC-307')!).getByText('No OWASP category'))
    const section = document.getElementById('owasp-top-10')!.parentElement!
    expect(section).toHaveTextContent('Hover a chip to see the closest CWE.')
    const a05 = section.querySelector<HTMLElement>('[data-owasp-category="A05"]')!
    expect(a05).toHaveTextContent('A05:2025')
    expect(within(a05).getByRole('link', { name: 'SF-SEC-601' })).toHaveAttribute(
      'href',
      '/docs/issue-codes#SF-SEC-601',
    )
    expect(section.querySelectorAll('[data-owasp-category]')).toHaveLength(10)
  })
})
