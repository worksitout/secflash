// Tests for the report polish pass with the real-shaped fixture (fixtures/large.json) and the
// scenario fixtures: the subgroup head band has its own tone token in both themes; a partial check
// says what failed in plain words with the fix, without a second Partial tag; code ranges are chips
// with a tooltip; the finding detail is bordered blocks in a plain well with a footer of actions.
// Uses: vitest, @testing-library/react, pages/reports/ReportPage, report/fixtures, node:fs.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { MemoryRouter } from 'react-router'
import type { ReportData } from '@/api/report'
import { ReportBody } from '@/pages/reports/ReportPage'
import full from './fixtures/full.json'
import large from './fixtures/large.json'
import speed from './fixtures/speed.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
  useSpeedPages: () => ({ data: undefined }),
}))

function show(data: unknown) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <ReportBody r={data as ReportData} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const tokens = readFileSync(resolve(__dirname, '../../styles/tokens.css'), 'utf-8')

describe('Report polish', { timeout: 30000 }, () => {
  it('gives subgroup heads their own tone, in dark and light', () => {
    show(large)
    const head = document.querySelector('#panel-security h3')!.parentElement!
    expect(head).toHaveClass('bg-subhead')
    // Defined for dark (:root) and again for light.
    expect(tokens.match(/--subhead:/g)?.length).toBe(2)
  })

  it('says a partial check in plain words, with the fix, and no extra Partial tag', () => {
    show(speed)
    const notes = screen.getAllByRole('note')
    expect(notes).toHaveLength(1) // only Real visitors misses the CrUX numbers
    expect(notes[0]).toHaveTextContent('Only partly checked.')
    expect(notes[0]).toHaveTextContent(/Real-visitor data \(Chrome UX Report\) isn’t|isn't/)
    expect(notes[0]).not.toHaveTextContent('HTTP 403')
    const link = within(notes[0]).getByRole('link', { name: /Turn it on in Google Cloud/ })
    expect(link).toHaveAttribute('href', expect.stringContaining('chromeuxreport.googleapis.com'))
    for (const h of document.querySelectorAll('#panel-speed h3'))
      expect(h.parentElement).not.toHaveTextContent('Partial')
  })

  it('shows a code range as a chip that explains itself on focus', async () => {
    show(speed)
    const chip = [...document.querySelectorAll<HTMLElement>('[data-code-range]')].find(
      (c) => c.textContent === 'SF-SPD-300–399',
    )!
    expect(chip).toHaveClass('font-mono')
    act(() => chip.focus())
    expect(await screen.findByRole('tooltip')).toHaveTextContent(
      'Issue codes for Best practices: every issue here has a code from this range, so you can look it up or tell an AI agent which one you mean.',
    )
  })

  it('lays the finding out in the panel as flat parts with a footer of actions', async () => {
    show(full)
    const row = document.getElementById('f-SF-SEC-104')!
    await userEvent.click(within(row).getAllByRole('button')[0])
    const sheet = await screen.findByRole('dialog')
    const detail = sheet.querySelector<HTMLElement>('[data-finding-detail]')!
    // No cards inside the panel.
    expect(detail).not.toHaveClass('border')
    const blocks = [...detail.querySelectorAll('section')]
    const titles = blocks.map((b) => b.querySelector('h4')?.textContent)
    for (const title of ['What we found', 'Why it matters', 'How to fix', 'Evidence'])
      expect(titles).toContain(title)
    expect(titles.indexOf('How to fix')).toBeLessThan(titles.indexOf('Evidence'))
    for (const b of blocks) expect(b).not.toHaveClass('border')
    const footer = within(sheet)
      .getByRole('button', { name: /Copy fix prompt/ })
      .closest('footer')!
    for (const name of [/Copy fix prompt/, /Re-check/, /Ignore/])
      expect(within(footer).getByRole('button', { name })).toBeInTheDocument()
    expect(within(footer).getByRole('link', { name: /Open issue/ })).toBeInTheDocument()
  })

  it('prints every finding written out, in bordered blocks', () => {
    show(full)
    act(() => {
      window.dispatchEvent(new Event('beforeprint'))
    })
    const row = document.getElementById('f-SF-SEC-104')!
    const detail = row.querySelector<HTMLElement>('[data-finding-detail]')!
    // The body is a plain well, not a card around the blocks.
    expect(detail).not.toHaveClass('border')
    const blocks = [...detail.querySelectorAll('section')]
    expect(blocks.map((b) => b.querySelector('h4')?.textContent)).toEqual([
      'What we found',
      'Evidence',
      'Why it matters',
      'How to fix',
    ])
    for (const b of blocks) expect(b).toHaveClass('border', 'bg-card')
    // What we found and Evidence span both columns; Why | How sit side by side at 1280px+.
    expect(blocks[0]).toHaveClass('xl:col-span-2')
    expect(blocks[2]).not.toHaveClass('xl:col-span-2')
    act(() => {
      window.dispatchEvent(new Event('afterprint'))
    })
  })

  it('shows facts about the host in one row, apart from the issues and the New list', async () => {
    show(full)
    const facts = document.querySelector<HTMLElement>('#panel-security [data-host-facts]')!
    const btn = within(facts).getByRole('button', { name: /What we saw about the host/ })
    expect(btn).toHaveTextContent('2')
    await userEvent.click(btn)
    expect(within(facts).getByText('SPF Record - Detection')).toBeVisible()
    expect(within(facts).getByText('v=sp…all')).toBeInTheDocument()
    expect(document.querySelector('[id^="f-SF-SEC-307"]')).toBeNull()
    const changes = document.querySelector<HTMLElement>('[data-changes]')!
    expect(changes).not.toHaveTextContent('SPF Record')
    expect(changes).not.toHaveTextContent('Missing Security Headers')
  })
})
