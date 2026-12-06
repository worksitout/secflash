// Tests for the app timeline: the maths (where a moment sits, events by day, ticks, labels that
// never overlap, the 24 hours after a deploy), the words (line labels and the sentence under the
// chart, only what the data shows) and the card in the DOM (the range and the Deploys | Issues |
// Changes tabs it asks for, lines that open the thing itself from the keyboard, a picked deploy
// listing its next 24 hours, a day of issues listing them, and the empty states in plain words).
// Uses: vitest, @testing-library/react, AppTimeline, timelineData, timelineWords. Used by:
// `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Timeline } from '@/api/hooks-timeline'
import { AppTimeline } from './AppTimeline'
import {
  aftermath,
  byDay,
  dayAfter,
  dayWords,
  labelWidth,
  lasted,
  placeLabels,
  rangeOf,
  ticks,
  xOf,
} from './timelineData'
import { changeLabel, deployLabel, issueLabel, shortChange, summary } from './timelineWords'

const useTimeline = vi.fn()
vi.mock('@/api/hooks-timeline', () => ({ useTimeline: (...a: unknown[]) => useTimeline(...a) }))

const UNTIL = Date.parse('2026-11-10T12:00:00Z')
const DAY = 86_400_000
const at = (daysAgo: number) => new Date(UNTIL - daysAgo * DAY).toISOString()

const issue = (
  finding_id: number,
  when: number,
  kind: 'opened' | 'fixed',
  severity = 'medium',
) => ({
  finding_id,
  at: at(when),
  kind,
  severity,
  title: `Issue ${finding_id}`,
  code: 'SF-SEC-101',
})

const DATA: Timeline = {
  days: 30,
  since: at(30),
  until: at(0),
  scores: [
    { scan_id: 1, at: at(40), overall: 82 },
    { scan_id: 2, at: at(20), overall: 78 },
    { scan_id: 3, at: at(6.8), overall: 61 },
  ],
  deploys: [
    { scan_id: 11, at: at(21), kind: 'push' },
    { scan_id: 12, at: at(7), kind: 'deploy' },
  ],
  changes: [
    { id: 1, at: at(6.9), part: 'headers', severity: 'medium', title: 'CSP removed' },
    { id: 2, at: at(15), part: 'certificate', severity: 'info', title: 'Certificate renewed' },
  ],
  issues: [
    { ...issue(5, 6.85, 'opened'), title: 'No CSP header' },
    { ...issue(6, 6.84, 'opened', 'critical'), title: 'Key in bundle' },
    { ...issue(7, 2, 'fixed'), title: 'Old cookie' },
  ],
  outages: [{ start: at(6.5), end: at(6.36), ongoing: false }],
  changes_checked: true,
  uptime_checked: true,
  cut: [],
}

function show(data: Timeline | null = DATA, more: Record<string, unknown> = {}) {
  useTimeline.mockReturnValue({ data: data ?? undefined, ...more })
  return render(
    <MemoryRouter>
      <AppTimeline appId={4} />
    </MemoryRouter>,
  )
}

describe('timeline maths', () => {
  const range = rangeOf(DATA)

  it('places a moment as a share of the range and keeps it on the axis', () => {
    expect(xOf(at(30), range)).toBe(0)
    expect(xOf(at(15), range)).toBe(50)
    expect(xOf(at(0), range)).toBe(100)
    expect(xOf(at(40), range)).toBe(0)
    expect(xOf(UNTIL + DAY, range)).toBe(100)
  })

  it('gathers events by the day they happened on, one line per day', () => {
    const groups = byDay(DATA.issues, range)
    expect(groups.map((g) => g.items.map((i) => i.finding_id))).toEqual([[5, 6], [7]])
    expect(groups[0].x).toBeCloseTo(xOf(at(6.85), range))
    expect(byDay([], range)).toEqual([])
  })

  it('labels the axis for each range', () => {
    expect(ticks(range, 30)).toHaveLength(7)
    expect(ticks(range, 30)[0].x).toBe(0)
    expect(ticks(range, 30)[6].x).toBe(100)
    const week = { since: UNTIL - 7 * DAY, until: UNTIL }
    expect(ticks(week, 7)).toHaveLength(8)
    expect(ticks({ since: UNTIL - 90 * DAY, until: UNTIL }, 90)).toHaveLength(7)
  })

  it('puts a label on its line right, else its left, else a second row, else leaves it out', () => {
    const shape = (lines: { x: number; text: string }[]) =>
      placeLabels(lines, 1000).map((p) => [p.index, p.row, p.anchor])
    // Far apart: each on its right, in the top row. At the edge: on the left.
    expect(
      shape([
        { x: 100, text: 'Deploy' },
        { x: 400, text: 'Deploy' },
        { x: 990, text: 'Deploy' },
      ]),
    ).toEqual([
      [0, 0, 'start'],
      [1, 0, 'start'],
      [2, 0, 'end'],
    ])
    // The second line's right is crossed by the third line, its left by the first label: row 2.
    expect(
      shape([
        { x: 100, text: 'Security header removed' },
        { x: 300, text: 'Deploy' },
        { x: 320, text: 'Deploy' },
      ]),
    ).toEqual([
      [0, 0, 'start'],
      [1, 1, 'end'],
      [2, 0, 'start'],
    ])
    // Squeezed between two lines on both sides: no label.
    expect(
      shape([
        { x: 100, text: 'Deploy' },
        { x: 108, text: 'Deploy' },
        { x: 116, text: 'Deploy' },
      ]),
    ).toEqual([
      [0, 0, 'end'],
      [2, 0, 'start'],
    ])
  })

  it('never lets labels touch each other or a line that is not theirs', () => {
    const gaps = [12, 70, 140, 30, 95]
    let x = 40
    const lines = Array.from({ length: 13 }, (_, i) => {
      x += gaps[i % gaps.length]
      return { x, text: ['Deploy', '4 opened · 9 fixed', '2 changes', 'Push'][i % 4] }
    })
    const placed = placeLabels(lines, 980)
    expect(placed.length).toBeGreaterThanOrEqual(4)
    expect(placed.length).toBeLessThan(lines.length)
    for (const a of placed) {
      expect(a.to - a.from).toBe(labelWidth(lines[a.index].text))
      lines.forEach((l, j) => {
        if (j !== a.index) expect(l.x <= a.from || l.x >= a.to).toBe(true)
      })
      for (const b of placed)
        if (a !== b && a.row === b.row) expect(a.to <= b.from || b.to <= a.from).toBe(true)
    }
  })

  it('collects what happened in the 24 hours after a deploy', () => {
    const deploy = DATA.deploys[1]
    const after = aftermath(deploy, DATA)
    expect(after.changes.map((c) => c.id)).toEqual([1])
    expect(after.issues.map((i) => i.finding_id)).toEqual([5, 6])
    expect(after.outages).toHaveLength(1)
    expect(after.score).toEqual({ before: 78, after: 61 })
    const quiet = aftermath(DATA.deploys[0], DATA)
    expect(quiet).toEqual({ changes: [], issues: [], outages: [], score: null })
    const band = dayAfter(deploy, range)
    expect(band.width).toBeCloseTo(100 / 30)
    expect(band.x).toBeCloseTo(xOf(deploy.at, range))
  })

  it('says how long an outage lasted', () => {
    expect(lasted({ start: at(1), end: at(1 - 200 / 1440), ongoing: false })).toBe('3 h 20 min')
    expect(lasted({ start: at(1), end: at(1 - 18 / 1440), ongoing: false })).toBe('18 min')
    expect(lasted({ start: at(1), end: at(1), ongoing: false })).toBe('under a minute')
  })
})

describe('timeline words', () => {
  it('labels each line by what it stands for, leaving out a zero', () => {
    expect(deployLabel([DATA.deploys[1]])).toBe('Deploy')
    expect(deployLabel([DATA.deploys[0]])).toBe('Push')
    expect(deployLabel([...DATA.deploys, DATA.deploys[1]])).toBe('2 deploys · 1 push')
    expect(issueLabel(DATA.issues)).toBe('2 opened · 1 fixed')
    expect(issueLabel([DATA.issues[2]])).toBe('1 fixed')
    expect(changeLabel([DATA.changes[0]])).toBe('CSP removed')
    expect(changeLabel(DATA.changes)).toBe('2 changes')
    expect(shortChange('Security header removed: Content-Security-Policy')).toBe(
      'Security header removed',
    )
    expect(shortChange('New third-party scripts from more new hosts')).toBe(
      'New third-party scripts…',
    )
    expect(shortChange('Certificate replaced, covering other names')).toBe('Certificate replaced')
  })

  it('says how the score moved after the first and the last deploy', () => {
    expect(summary(DATA, 'deploys')).toBe(
      '1 deploy and 1 push in 30 days. The score went from 82 to 78 after the first and from 78 to 61 after the last.',
    )
    const one = { ...DATA, deploys: [DATA.deploys[1]], scores: [...DATA.scores.slice(0, 2)] }
    expect(summary(one, 'deploys')).toBe('1 deploy in 30 days.')
    const same = {
      ...one,
      scores: [...DATA.scores.slice(0, 2), { ...DATA.scores[2], overall: 78 }],
    }
    expect(summary(same, 'deploys')).toBe('1 deploy in 30 days. The score stayed at 78 after it.')
    expect(summary({ ...DATA, deploys: [] }, 'deploys')).toBe(
      'No deploys or pushes in the last 30 days.',
    )
  })

  it('counts issues opened and fixed, and names a day most opened on', () => {
    expect(summary(DATA, 'issues')).toBe('2 issues opened and 1 fixed in 30 days.')
    const busy = {
      ...DATA,
      issues: [
        issue(1, 20, 'opened'),
        issue(2, 20, 'opened'),
        issue(3, 20, 'opened'),
        issue(4, 20, 'opened'),
        issue(5, 3, 'opened'),
      ],
    }
    expect(summary(busy, 'issues')).toBe(
      `5 issues opened in 30 days, none fixed. 4 of the 5 opened on ${dayWords(at(20))}.`,
    )
    expect(summary({ ...DATA, issues: [DATA.issues[2]] }, 'issues')).toBe(
      '1 issue fixed in 30 days, none opened.',
    )
    expect(summary({ ...DATA, cut: ['issues'], issues: busy.issues.slice(4) }, 'issues')).toBe(
      'At least 1 issue opened in 30 days.',
    )
  })

  it('counts changes and names the latest, or says the site is not checked', () => {
    expect(summary(DATA, 'changes')).toBe(
      `2 changes seen on the live site in 30 days. The latest, on ${dayWords(at(6.9))}: CSP removed.`,
    )
    expect(summary({ ...DATA, changes: [DATA.changes[1]] }, 'changes')).toBe(
      `1 change seen on the live site in 30 days, on ${dayWords(at(15))}: Certificate renewed.`,
    )
    expect(summary({ ...DATA, changes: [] }, 'changes')).toBe(
      'No changes seen on the live site in the last 30 days.',
    )
    expect(summary({ ...DATA, changes_checked: false }, 'changes')).toBe(
      'Changes on the live site are not checked for this app.',
    )
  })
})

describe('AppTimeline', () => {
  it('asks for the range picked and shows deploys first, then issues or changes', async () => {
    show()
    const card = screen.getByRole('region', { name: 'Timeline' })
    expect(useTimeline).toHaveBeenLastCalledWith(4, 30)
    const ranges = within(card).getByRole('group', { name: 'Time range' })
    expect(
      within(ranges)
        .getAllByRole('button')
        .map((b) => b.textContent),
    ).toEqual(['Last 7 days', 'Last 30 days', 'Last 90 days'])
    await userEvent.click(within(ranges).getByRole('button', { name: 'Last 90 days' }))
    expect(useTimeline).toHaveBeenLastCalledWith(4, 90)

    const kinds = within(card).getByRole('group', { name: 'Events shown' })
    expect(
      within(kinds)
        .getAllByRole('button')
        .map((b) => [b.textContent, b.getAttribute('aria-pressed')]),
    ).toEqual([
      ['Deploys', 'true'],
      ['Issues', 'false'],
      ['Changes', 'false'],
    ])
    expect(document.querySelectorAll('[data-event-line]')).toHaveLength(2)
    expect(screen.getByText(/^1 deploy and 1 push in 30 days/)).toBeInTheDocument()
    await userEvent.click(within(kinds).getByRole('button', { name: 'Issues' }))
    expect(document.querySelectorAll('[data-event-line]')).toHaveLength(2)
    expect(screen.getByText('2 opened')).toBeInTheDocument()
    expect(screen.getByText('1 fixed')).toBeInTheDocument()
    expect(screen.getByText('2 issues opened and 1 fixed in 30 days.')).toBeInTheDocument()
  })

  it('draws the score with a dot per report that opens it', () => {
    show()
    const link = (name: RegExp) => screen.getByRole('link', { name }).getAttribute('href')
    expect(link(/Score 78/)).toBe('/reports/2')
    expect(link(/Score 61/)).toBe('/reports/3')
    // The score before the range starts the line but is not a dot.
    expect(screen.queryByRole('link', { name: /Score 82/ })).not.toBeInTheDocument()
    expect(screen.getByText('Score 61')).toBeInTheDocument()
  })

  it('lists the 24 hours after a picked deploy, from the keyboard too', async () => {
    const user = userEvent.setup()
    show()
    const deploy = screen.getByRole('button', { name: /Deploy$/ })
    expect(document.querySelector('[data-day-after]')).toBeNull()
    deploy.focus()
    await user.keyboard('{Enter}')
    expect(deploy).toHaveAttribute('aria-pressed', 'true')
    expect(document.querySelector('[data-day-after]')).not.toBeNull()
    expect(
      screen.getByRole('heading', { name: /In the 24 hours after the deploy on/ }),
    ).toBeInTheDocument()
    const rows = screen.getAllByRole('listitem').map((li) => li.textContent)
    expect(rows.some((r) => r?.includes('Change seen: CSP removed'))).toBe(true)
    expect(rows.some((r) => r?.includes('Issue opened: Key in bundle'))).toBe(true)
    expect(rows.some((r) => r?.includes('Down for 3 h 22 min'))).toBe(true)
    expect(screen.getByRole('link', { name: /Deploy: open its report/ })).toHaveAttribute(
      'href',
      '/reports/12',
    )
    await user.keyboard(' ')
    expect(document.querySelector('[data-day-after]')).toBeNull()
    await user.click(screen.getByRole('button', { name: /Push$/ }))
    expect(screen.getByText('Nothing changed, no new issues, no downtime.')).toBeInTheDocument()
  })

  it('lists a day of issues, and opens a single change itself', async () => {
    show()
    await userEvent.click(screen.getByRole('button', { name: 'Issues' }))
    await userEvent.click(screen.getByRole('button', { name: /2 opened$/ }))
    const list = within(screen.getByRole('list', { name: /^Issues opened and fixed on / }))
    expect(list.getByRole('link', { name: /Issue opened: No CSP header/ })).toHaveAttribute(
      'href',
      '/issues/5',
    )
    expect(list.getByRole('link', { name: /Issue opened: Key in bundle/ })).toHaveAttribute(
      'href',
      '/issues/6',
    )
    await userEvent.click(screen.getByRole('button', { name: 'Changes' }))
    expect(screen.queryByRole('list', { name: /^Issues opened/ })).toBeNull()
    expect(screen.getByRole('link', { name: /Change seen: Certificate renewed/ })).toHaveAttribute(
      'href',
      '/monitoring/changes?tab=app&app=4',
    )
  })

  it('says in plain words when a report is alone or the changes are not checked', async () => {
    show({ ...DATA, scores: [DATA.scores[2]], changes: [], changes_checked: false })
    expect(
      screen.getByText('One report so far. The line starts with the second.'),
    ).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Changes' }))
    expect(
      screen.getByText('Changes on the live site are not checked for this app.'),
    ).toBeInTheDocument()
    expect(document.querySelectorAll('[data-event-line]')).toHaveLength(0)
  })

  it('says so in one sentence when the range holds nothing at all', () => {
    show({ ...DATA, scores: [], deploys: [], changes: [], issues: [], changes_checked: false })
    expect(screen.getByText(/Nothing in the last 30 days/)).toHaveTextContent(
      'Changes on the live site are not checked for this app.',
    )
    expect(screen.queryByRole('group', { name: 'Events shown' })).toBeNull()
  })

  it('shows a loading state and a failed load', () => {
    const { unmount } = show(null, { isLoading: true })
    expect(screen.getByLabelText('Loading')).toBeInTheDocument()
    unmount()
    show(null, { isError: true, error: { detail: 'boom' } })
    expect(screen.getByText(/Could not load the timeline/i)).toBeInTheDocument()
  })
})
