// Tests for the Detections page and what reads it: real rows with their code, time and technique;
// the panel with what happened, how sure that kind is, the technique's link to MITRE and what to
// check; Mark as expected and the Expected tab; filters; each not-running state in its own words;
// what a look can miss; a failed look, an unread part and logins that can't be read never reading
// as a change; Overview's line; and Coverage's Hit and Live cells.
// Uses: vitest, @testing-library/react, react-router, sonner's Toaster, the Monitoring pages,
// lib/detections. Used by: `pnpm test`.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { optionTexts } from '@/test/select'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { Detection, WatchState } from '@/api/hooks-detections'
import { Toaster } from '@/components/ui/sonner'
import { COVERAGE } from '@/lib/attackCoverage'
import { coverageHits, watchLine } from '@/lib/detections'
import CoveragePage from './CoveragePage'
import DetectionsPage from './DetectionsPage'

const setExpected = vi.fn((_id: number, _expected: boolean) => Promise.resolve())
let state: WatchState
let items: Detection[]

vi.mock('@/api/hooks-detections', () => ({
  useDetections: () => ({ data: { state, items }, isLoading: false }),
}))
vi.mock('@/api/expected', () => ({
  setDetectionExpected: (id: number, expected: boolean) => setExpected(id, expected),
}))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({ ready: true, projects: [], apps: [], repos: [], servers: [] }),
}))

const HOUR = 3_600_000
const ago = (hours: number) => new Date(Date.now() - hours * HOUR).toISOString()

const running: WatchState = {
  running: true,
  reason: '',
  every: 'every 5 minutes',
  baseline_at: ago(200),
  checked_at: ago(0.05),
  error: '',
  unread: [],
  new_last_7_days: 2,
}

const KEY_TECHNIQUE = {
  id: 'T1098.004',
  name: 'SSH Authorized Keys',
  url: 'https://attack.mitre.org/techniques/T1098/004/',
}
const CRON_TECHNIQUE = {
  id: 'T1053.003',
  name: 'Cron',
  url: 'https://attack.mitre.org/techniques/T1053/003/',
}

const detection = (over: Partial<Detection>): Detection => ({
  id: 1,
  at: ago(2),
  watch: 'host',
  server_id: 3,
  server_name: 'box',
  code: 'SF-DET-101',
  severity: 'critical',
  title: 'New SSH key for alice',
  detail: 'A ssh-ed25519 key with the fingerprint SHA256:abc can now log in as alice.',
  item: 'alice SHA256:abc',
  status: 'new',
  techniques: [KEY_TECHNIQUE],
  confidence: 'high',
  confidence_note: '',
  ...over,
})

const login = () =>
  detection({
    id: 4,
    watch: 'log',
    code: 'SF-DET-403',
    severity: 'medium',
    title: 'SSH login from a new address: 198.51.100.7',
    detail: 'Someone logged in with a key at 2026-11-10 12:01 UTC.',
    item: '198.51.100.7',
    techniques: [],
    confidence: 'medium',
    confidence_note: 'Your own login from a new network looks the same.',
  })

const cron = () =>
  detection({
    id: 2,
    code: 'SF-DET-201',
    severity: 'medium',
    title: 'New cron file: /etc/cron.d/backup',
    detail: 'It wasn’t there at the last look.',
    item: '/etc/cron.d/backup',
    techniques: [CRON_TECHNIQUE],
  })

function open(path = '/monitoring/detections') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="monitoring/detections" element={<DetectionsPage />} />
        <Route path="monitoring/coverage" element={<CoveragePage />} />
      </Routes>
      <Toaster />
    </MemoryRouter>,
  )
}

const list = () => screen.getByRole('list', { name: 'Detections' })

beforeEach(() => {
  setExpected.mockClear()
  state = running
  items = [detection({}), cron()]
})

describe('Detections rows', () => {
  it('shows each detection with its code, what happened, where and how serious', () => {
    open()
    const rows = within(list()).getAllByRole('listitem')
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveTextContent('SF-DET-101')
    expect(rows[0]).toHaveTextContent('New SSH key for alice')
    expect(rows[0]).toHaveTextContent('box')
    expect(rows[0]).toHaveTextContent('Critical')
    expect(rows[0]).toHaveTextContent(/2 hours ago|2h ago/)
  })

  it('opens the panel with what happened, the technique on MITRE and what to check', () => {
    open()
    fireEvent.click(within(list()).getByRole('button', { name: /New SSH key for alice/ }))
    const panel = within(screen.getByRole('dialog'))
    expect(panel.getByText(/can now log in as alice/)).toBeInTheDocument()
    expect(panel.getByText('alice SHA256:abc')).toBeInTheDocument()
    expect(
      panel.getByRole('link', { name: 'ATT&CK T1098.004 SSH Authorized Keys' }),
    ).toHaveAttribute('href', 'https://attack.mitre.org/techniques/T1098/004/')
    expect(panel.getByRole('heading', { name: 'Why it matters' })).toBeInTheDocument()
    expect(panel.getByRole('heading', { name: 'What to check' })).toBeInTheDocument()
    expect(panel.queryByRole('heading', { name: 'How to fix' })).toBeNull()
    expect(panel.getByRole('button', { name: /Mark as expected/ })).toBeInTheDocument()
    expect(panel.getByRole('heading', { name: 'How sure' }).closest('section')).toHaveTextContent(
      /High\.$/,
    )
  })

  it('says how sure a kind of detection is, and what else looks the same', () => {
    items = [login()]
    open()
    fireEvent.click(within(list()).getByRole('button', { name: /SSH login from a new address/ }))
    const sure = within(screen.getByRole('dialog')).getByRole('heading', { name: 'How sure' })
    expect(sure.closest('section')).toHaveTextContent(
      'Medium. Your own login from a new network looks the same.',
    )
  })

  it('marks one as expected: the row leaves and the call names it', async () => {
    open()
    const row = within(list()).getAllByRole('listitem')[0]
    fireEvent.click(within(row).getByRole('button', { name: 'Mark as expected' }))
    expect(setExpected).toHaveBeenCalledWith(1, true)
    expect(within(list()).queryByText('New SSH key for alice')).toBeNull()
    expect(await screen.findByText('Marked as expected')).toBeInTheDocument()
  })

  it('keeps expected ones under Show: Expected, with Bring back', async () => {
    items = [detection({ status: 'expected' }), cron()]
    open('/monitoring/detections?tab=expected')
    const show = screen.getByRole('combobox', { name: 'Show' })
    expect(show).toHaveTextContent('Expected (1)')
    expect(await optionTexts(userEvent.setup(), show)).toEqual(['New (1)', 'Expected (1)'])
    fireEvent.keyDown(screen.getByRole('listbox'), { key: 'Escape' })
    const rows = within(list()).getAllByRole('listitem')
    expect(rows).toHaveLength(1)
    fireEvent.click(within(rows[0]).getByRole('button', { name: 'Bring back' }))
    await waitFor(() => expect(setExpected).toHaveBeenCalledWith(1, false))
  })

  it('filters by severity, search and time', () => {
    items = [detection({}), cron(), detection({ id: 3, title: 'An old one', at: ago(24 * 20) })]
    const { unmount } = open('/monitoring/detections?severity=medium')
    expect(within(list()).getAllByRole('listitem')).toHaveLength(1)
    expect(list()).toHaveTextContent('New cron file')
    unmount()
    open('/monitoring/detections?q=T1098')
    expect(list()).toHaveTextContent('New SSH key for alice')
    expect(list()).not.toHaveTextContent('New cron file')
    expect(list()).not.toHaveTextContent('An old one')
  })

  it('says a quiet range is quiet, not safe', () => {
    items = []
    open()
    expect(screen.getByText('No events or changes on the box in this range.')).toBeInTheDocument()
    expect(screen.getByTestId('watch-timing')).toHaveTextContent(/Checks: every \d+ minutes/)
    expect(screen.getByRole('link', { name: 'Change in Schedules' })).toHaveAttribute(
      'href',
      '/monitoring/schedules',
    )
    expect(screen.getByRole('link', { name: 'How Host watch works' })).toHaveAttribute(
      'href',
      '/docs/host-watch',
    )
    expect(screen.queryByText(/can miss something that starts and ends/)).toBeNull()
  })
})

describe('Detections when the host watch has no answers', () => {
  it.each([
    ['not_set_up', 'Host watch isn’t running', /inside checks, which aren’t set up/],
    ['off', 'Host watch is off', /doesn’t mean nothing happened/],
    ['waiting', 'Waiting for the first look', /records what the box looks like now/],
    ['hosted', 'Host watch isn’t part of the hosted version', /that box isn’t yours/],
  ])('says so for %s, with no empty list to misread', (reason, title, text) => {
    state = { ...running, running: false, reason }
    items = []
    open()
    expect(screen.getByRole('heading', { name: title })).toBeInTheDocument()
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Detections' })).toBeNull()
    expect(screen.queryByText('Nothing changed on the box in this range.')).toBeNull()
  })

  it('links to Schedules when it is off, and keeps the rows from before', () => {
    state = { ...running, running: false, reason: 'off' }
    open()
    expect(screen.getByRole('link', { name: 'Turn it on in Schedules' })).toHaveAttribute(
      'href',
      '/monitoring/schedules',
    )
    expect(list()).toHaveTextContent('New SSH key for alice')
  })

  it('says the last look failed and that it is not a change', () => {
    state = { ...running, running: false, reason: 'failed', error: 'could not reach host-audit' }
    open()
    const note = screen.getByText(/The last look failed: could not reach host-audit/)
    expect(note).toHaveTextContent('doesn’t count as a change')
    expect(list()).toBeInTheDocument()
  })

  it('names what the last look could not read', () => {
    state = {
      ...running,
      unread: [
        { part: 'ssh_keys', why: 'authorized_keys: PermissionError' },
        { part: 'ports', why: 'tcp: missing or empty' },
      ],
    }
    open()
    const note = screen.getByText(/The last look couldn’t read SSH keys and listening ports/)
    expect(note).toHaveTextContent('doesn’t count as a change')
  })

  it('says when this box’s logins can’t be read, apart from the other parts', () => {
    state = {
      ...running,
      unread: [
        { part: 'logins', why: 'no /var/log/auth.log. Installing rsyslog adds auth.log' },
        { part: 'sent', why: 'net/dev: missing or empty' },
      ],
    }
    open()
    const note = screen.getByText(/Can’t read logins on this box: no \/var\/log\/auth\.log/)
    expect(note).toHaveTextContent('Installing rsyslog adds auth.log. Nothing is guessed')
    expect(screen.getByText(/The last look couldn’t read bytes sent\./)).toBeInTheDocument()
  })

  it('still lists what is not watched yet', () => {
    open()
    const planned = within(screen.getByRole('list', { name: 'Not watched yet' }))
    expect(planned.getByText('Startup scripts')).toBeInTheDocument()
    expect(planned.queryByText('Listening ports')).toBeNull()
    expect(planned.queryByText('Logins')).toBeNull()
  })
})

describe('Overview’s attack detection line', () => {
  it('counts what is new, or says nothing is', () => {
    expect(watchLine(running)).toBe('2 new in the last 7 days')
    expect(watchLine({ ...running, new_last_7_days: 0 })).toBe('Nothing new in the last 7 days')
  })

  it.each([
    ['not_set_up', 'Not set up'],
    ['off', 'Off'],
    ['waiting', 'Waiting for the first look'],
    ['hosted', 'Not part of the hosted version'],
    ['failed', 'The last look failed'],
  ])('never reads as all clear for %s', (reason, words) => {
    expect(watchLine({ ...running, running: false, reason, new_last_7_days: 0 })).toBe(words)
  })
})

describe('Coverage hits', () => {
  it('lands a detection on its technique’s cell, by the parent technique', () => {
    const key = detection({ at: ago(1) })
    const older = detection({ id: 9, at: ago(30) })
    const { hits, lastSeen } = coverageHits([older, key, cron()])
    expect([...hits].sort()).toEqual(['Account Manipulation', 'Scheduled Task/Job'])
    expect(lastSeen['Account Manipulation']).toBe(key.at)
  })

  it('leaves out what was marked as expected', () => {
    expect(coverageHits([detection({ status: 'expected' })]).hits.size).toBe(0)
  })

  it('shows the Hit on the map and counts it', () => {
    open('/monitoring/coverage')
    const map = within(screen.getByRole('region', { name: 'MITRE ATT&CK matrix' }))
    expect(
      map.getAllByRole('button', { name: 'Account Manipulation: Hit' }).length,
    ).toBeGreaterThan(0)
    expect(map.queryByRole('button', { name: 'Brute Force: Hit' })).toBeNull()
    expect(screen.queryByText(/host watch isn’t running/)).toBeNull()
  })

  it('marks what the host watch reads as Live, every 5 minutes', () => {
    for (const name of [
      'Scheduled Task/Job',
      'Account Manipulation',
      'Create Account',
      'Create or Modify System Process',
      'Modify Authentication Process',
      'Hijack Execution Flow',
    ]) {
      expect(COVERAGE[name].live, name).toBe(true)
      expect(COVERAGE[name].every, name).toBe('Every 5 min')
    }
    expect(COVERAGE['Boot or Logon Initialization Scripts'].live).toBe(false)
  })

  it('marks logins, load and traffic as Live, and nothing that has no check', () => {
    for (const name of [
      'Brute Force',
      'Valid Accounts',
      'Indicator Removal',
      'Resource Hijacking',
      'Remote Services',
      'Application Layer Protocol',
      'Exfiltration Over C2 Channel',
      'Exfiltration Over Web Service',
    ]) {
      expect(COVERAGE[name].live, name).toBe(true)
      expect(COVERAGE[name].every, name).toBe('Every 5 min')
    }
    for (const name of ['Defacement', 'Non-Standard Port', 'Active Scanning']) {
      expect(COVERAGE[name].live, name).toBe(false)
    }
    const brute = detection({ ...login(), techniques: [{ ...KEY_TECHNIQUE, id: 'T1110' }] })
    expect([...coverageHits([brute]).hits]).toEqual(['Brute Force'])
  })
})
