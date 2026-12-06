// Tests for the Coverage page's technique panel and By tactic table: one scrollbar on the map, the
// smaller cells, what the panel says for a watched, a planned and an unseen technique, the real
// detections that landed on a technique with their links, and a tactic's row opening in place to
// its techniques by state. Every live technique has its plain words.
// Uses: vitest, @testing-library/react, react-router, CoveragePage, lib/attackCoverage,
// lib/attackPlain, lib/detections. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { Detection, WatchState } from '@/api/hooks-detections'
import { COVERAGE } from '@/lib/attackCoverage'
import { ATTACK_TACTICS } from '@/lib/attackMatrix'
import { PLAIN } from '@/lib/attackPlain'
import { coverageHits, detectionLink } from '@/lib/detections'
import CoveragePage from './CoveragePage'

let items: Detection[]
const state = { running: true, reason: '', unread: [] } as unknown as WatchState

vi.mock('@/api/hooks-detections', () => ({
  useDetections: () => ({ data: { state, items }, isLoading: false }),
}))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({ ready: true, projects: [], apps: [], repos: [], servers: [] }),
}))

const ago = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString()

const key = (over: Partial<Detection> = {}): Detection => ({
  id: 1,
  at: ago(2),
  watch: 'host',
  server_id: 3,
  server_name: 'box',
  code: 'SF-DET-101',
  severity: 'critical',
  title: 'New SSH key for alice',
  detail: '',
  item: 'alice SHA256:abc',
  status: 'new',
  techniques: [{ id: 'T1098.004', name: 'SSH Authorized Keys', url: '' }],
  confidence: 'high',
  confidence_note: '',
  ...over,
})

function open(path = '/monitoring/coverage') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="monitoring/coverage" element={<CoveragePage />} />
      </Routes>
    </MemoryRouter>,
  )
}

const region = () => screen.getByRole('region', { name: 'MITRE ATT&CK matrix' })
const cell = (name: RegExp) => within(region()).getAllByRole('button', { name })[0]
const panel = () => within(screen.getByRole('dialog'))

beforeEach(() => {
  items = []
})

describe('the map', () => {
  it('has one scrollbar: the scroll area’s own', () => {
    open()
    expect(region()).toHaveClass('overflow-x-auto')
    expect(document.querySelector('[data-top-scrollbar]')).toBeNull()
    expect(region().parentElement?.children).toHaveLength(1)
  })

  it('has cells in the smaller text, at least 36px tall', () => {
    open()
    const button = cell(/^Service Stop/)
    expect(button).toHaveClass('text-cell', 'min-h-9', 'py-1.5')
  })
})

describe('the technique panel', () => {
  it('says what a watched technique is, what is watched, how often and what can’t be seen', () => {
    open()
    fireEvent.click(cell(/^Brute Force/))
    expect(panel().getByText('T1110')).toBeInTheDocument()
    expect(panel().getByText(/Credential Access · Watching/)).toBeInTheDocument()
    expect(panel().getByText(PLAIN['Brute Force'].what)).toBeInTheDocument()
    expect(panel().getByText('What we watch').parentElement).toHaveTextContent(
      COVERAGE['Brute Force'].signal,
    )
    expect(panel().getByText('How often').parentElement).toHaveTextContent('Every 5 min')
    expect(panel().getByText("What we can't see").parentElement).toHaveTextContent(
      PLAIN['Brute Force'].cantSee,
    )
    const landed = within(panel().getByRole('region', { name: 'Detections in the last 30 days' }))
    expect(landed.getByText('None.')).toBeInTheDocument()
    expect(landed.queryByRole('link')).toBeNull()
  })

  it('lists the real detections that landed on it, newest first, each linking to Detections', () => {
    const older = key({ id: 9, at: ago(400), title: 'New SSH key for root' })
    const expected = key({ id: 5, status: 'expected', title: 'New SSH key for deploy' })
    items = [older, key(), expected]
    open()
    fireEvent.click(cell(/^Account Manipulation: Hit/))
    const landed = within(panel().getByRole('region', { name: 'Detections in the last 30 days' }))
    expect(landed.getByText('Detections in the last 30 days: 2')).toBeInTheDocument()
    const links = landed.getAllByRole('link')
    expect(links.map((l) => l.textContent)).toEqual([
      'New SSH key for alice',
      'New SSH key for root',
    ])
    expect(links[0]).toHaveAttribute(
      'href',
      '/monitoring/detections?time=30d&q=New+SSH+key+for+alice',
    )
    expect(landed.getAllByRole('listitem')[0]).toHaveTextContent('box')
  })

  it('says what is planned for a planned technique, with no detections list', () => {
    open()
    fireEvent.click(cell(/^Defacement/))
    expect(panel().getByText('T1491.002')).toBeInTheDocument()
    expect(panel().getByText(/Impact · Planned/)).toBeInTheDocument()
    expect(panel().getByText("What we'll watch").parentElement).toHaveTextContent(
      COVERAGE.Defacement.signal,
    )
    expect(panel().queryByRole('region', { name: /Detections/ })).toBeNull()
  })

  it('says why a technique can’t be seen', () => {
    open()
    fireEvent.click(cell(/^Phishing for Information/))
    expect(panel().getByText(/Reconnaissance · Can't see/)).toBeInTheDocument()
    expect(panel().getByText("Why we can't see it").parentElement).toHaveTextContent(
      'This happens on the attacker’s side',
    )
    expect(panel().queryByText('What we watch')).toBeNull()
  })
})

describe('plain words', () => {
  it('has one sentence and a blind spot for every live technique, and for no other', () => {
    const live = Object.keys(COVERAGE).filter((name) => COVERAGE[name].live)
    expect(Object.keys(PLAIN).sort()).toEqual(live.sort())
    for (const words of Object.values(PLAIN)) {
      expect(words.what).toMatch(/^An attacker.*\.$/)
      expect(words.what.match(/\./g)).toHaveLength(1)
      expect(words.cantSee.length).toBeGreaterThan(10)
    }
  })

  it('keeps the landed detections to live techniques and to what wasn’t marked as expected', () => {
    const { landed } = coverageHits([key(), key({ id: 2, status: 'expected' })])
    expect(Object.keys(landed)).toEqual(['Account Manipulation'])
    expect(landed['Account Manipulation'].map((d) => d.id)).toEqual([1])
    expect(detectionLink(key({ title: 'a & b' }))).toBe('/monitoring/detections?time=30d&q=a+%26+b')
  })
})

describe('By tactic', () => {
  const row = (name: string) => screen.getByRole('rowheader', { name }).closest('tr')!
  const toggle = (name: string) => within(row(name)).getByRole('button', { name })

  it('names the count columns', () => {
    open('/monitoring/coverage?tab=tactics')
    expect(screen.getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Tactic',
      'Live',
      'Watching',
      'Partly',
      'Planned',
      "Can't see",
    ])
  })

  it('opens a tactic in place to its techniques, grouped by state', () => {
    items = [key()]
    open('/monitoring/coverage?tab=tactics')
    expect(toggle('Persistence')).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('button', { name: /^Create Account/ })).toBeNull()
    fireEvent.click(toggle('Persistence'))
    expect(toggle('Persistence')).toHaveAttribute('aria-expanded', 'true')
    const open_ = row('Persistence').nextElementSibling as HTMLElement
    const tactic = ATTACK_TACTICS.find((t) => t.name === 'Persistence')!
    expect(within(open_).getAllByRole('button')).toHaveLength(tactic.techniques.length)
    const groups = within(open_)
      .getAllByRole('region')
      .map((g) => g.getAttribute('aria-label')?.split(':')[0])
    expect(groups).toEqual(['Watching', 'Partly', 'Planned', "Can't see"])
    const watching = within(within(open_).getByRole('region', { name: /^Watching/ }))
    expect(watching.getByRole('button', { name: 'Create Account: Watching' })).toBeInTheDocument()
    // A hit technique stays with its level and keeps its Hit look.
    expect(watching.getByRole('button', { name: 'Account Manipulation: Hit' })).toBeInTheDocument()
    fireEvent.click(toggle('Persistence'))
    expect(screen.queryByRole('button', { name: /^Create Account/ })).toBeNull()
  })

  it('opens the same panel from a technique under its tactic', () => {
    items = [key()]
    open('/monitoring/coverage?tab=tactics')
    fireEvent.click(toggle('Persistence'))
    fireEvent.click(screen.getByRole('button', { name: 'Account Manipulation: Hit' }))
    expect(panel().getByRole('heading', { name: 'Account Manipulation' })).toBeInTheDocument()
    expect(panel().getByText(/Persistence · Hit/)).toBeInTheDocument()
    expect(panel().getByRole('link', { name: 'New SSH key for alice' })).toBeInTheDocument()
  })
})
