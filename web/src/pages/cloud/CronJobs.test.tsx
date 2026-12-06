// Tests for the Cloud page's Cron jobs part: a vercel.json that schedules jobs gives Repo setup a
// Cron jobs entry, with how many check no secret; its row under Hosting config is a link there
// (the jobs are listed once, not under the row too); the part lists each path with its schedule
// in plain words (the cron text when it is not a simple one) and a label for whether the route
// checks a secret; a file with no jobs gives no entry and no link; and the plain-words helper.
// Uses: vitest, @testing-library/react, CloudSections, overviewFixture, lib/cronWords.
// Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { CloudOverview } from '@/api/hooks-cloud'
import { cronWords } from '@/lib/cronWords'
import { CloudSections } from './CloudSections'
import { overviewOf } from './overviewFixture'

vi.mock('@/api/hooks-cloud', () => ({ useRepoScans: () => ({ isLoading: false, data: [] }) }))
vi.mock('@/api/hooks-team', () => ({
  usePeople: () => ({ data: [] }),
  useAssign: () => ({ mutate: vi.fn(), isPending: false }),
}))

type Cron = CloudOverview['setup_files']['parts'][number]['files'][number]['crons'][number]

const group = (crons: Cron[]): CloudOverview['setup_files'] => ({
  state: 'clear',
  to_fix: 0,
  read_at: '2026-11-10T09:00:00Z',
  note: '',
  unchecked: [],
  parts: [
    {
      id: 'hosting',
      name: 'Hosting config',
      state: 'clear',
      to_fix: 0,
      read_at: '2026-11-10T09:00:00Z',
      note: '',
      unchecked: [],
      issues: [],
      files: [
        { app_id: 1, app_name: 'Shop', file: 'vercel.json', host: 'Vercel', headers: [], crons },
      ],
    },
  ],
})

const show = (crons: Cron[], part = 'hosting') =>
  render(
    <MemoryRouter initialEntries={[`/cloud?part=${part}`]}>
      <CloudSections
        overview={overviewOf([], { setup_files: group(crons) })}
        providers={[]}
        showApp={false}
      />
    </MemoryRouter>,
  )

const CRONS: Cron[] = [
  { path: '/api/cron/a', schedule: '0 5 * * *', file: 'app/api/cron/a/route.ts', state: 'checked' }, // prettier-ignore
  { path: '/api/cron/b', schedule: '*/15 * * * *', file: 'api/cron/b.ts', state: 'open' },
  { path: '/api/cron/c', schedule: '5 4 1-3 * 2', file: null, state: 'unknown' },
]

const nav = () => within(screen.getByRole('navigation', { name: 'Cloud' }))

describe('Scheduled jobs in vercel.json', () => {
  it('links from the file to the Cron jobs part, and lists the jobs only there', () => {
    show(CRONS)
    expect(nav().getByRole('button', { name: /^Cron jobs/ })).toHaveAccessibleName(
      'Cron jobs 1 with no secret check',
    )
    expect(screen.queryByRole('list', { name: 'Scheduled jobs in vercel.json' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: '3 scheduled jobs' }))
    const part = within(screen.getByRole('region', { name: 'Cron jobs' }))
    expect(part.getByText('3 jobs')).toBeInTheDocument()
    expect(part.getByText('1 with no secret check')).toBeInTheDocument()
    expect(part.queryByRole('button', { name: /scheduled job/ })).toBeNull()
    const rows = within(
      part.getByRole('list', { name: 'Scheduled jobs in vercel.json' }),
    ).getAllByRole('listitem')
    expect(rows[0]).toHaveTextContent('/api/cron/aevery day at 05:00 UTCChecks a secret')
    expect(rows[1]).toHaveTextContent('/api/cron/bevery 15 minutesNo secret check')
    expect(rows[2]).toHaveTextContent('/api/cron/c5 4 1-3 * 2Couldn’t tell')
    expect(within(rows[1]).getByText('No secret check')).toHaveClass('text-medium')
    expect(within(rows[0]).getByText('Checks a secret')).not.toHaveClass('text-medium')
  })

  it('calls jobs that all check a secret nothing to fix', () => {
    show([CRONS[0]], 'crons')
    expect(nav().getByRole('button', { name: /^Cron jobs/ })).toHaveAccessibleName(
      'Cron jobs Nothing to fix',
    )
    expect(screen.getByRole('region', { name: 'Cron jobs' })).toHaveTextContent('1 job')
  })

  it('says "1 scheduled job" for one, and gives no entry or link for none', () => {
    const { unmount } = show([{ path: '/api/x', schedule: '', file: null, state: 'unknown' }])
    expect(screen.getByRole('button', { name: '1 scheduled job' })).toBeInTheDocument()
    unmount()
    show([])
    expect(screen.queryByText(/scheduled job/)).toBeNull()
    expect(nav().queryByRole('button', { name: /^Cron jobs/ })).toBeNull()
  })
})

describe('cronWords', () => {
  it.each([
    ['* * * * *', 'every minute'],
    ['*/5 * * * *', 'every 5 minutes'],
    ['*/1 * * * *', 'every minute'],
    ['0 * * * *', 'every hour'],
    ['30 * * * *', 'every hour at :30'],
    ['0 5 * * *', 'every day at 05:00 UTC'],
    ['15 14 * * 1', 'every Monday at 14:15 UTC'],
    ['0 0 * * 7', 'every Sunday at 00:00 UTC'],
    ['0 9 1 * *', 'on day 1 of every month at 09:00 UTC'],
    ['0 9 1 6 *', '0 9 1 6 *'],
    ['0 0-5 * * *', '0 0-5 * * *'],
    ['0 5 * *', '0 5 * *'],
  ])('%s', (cron, words) => {
    expect(cronWords(cron)).toBe(words)
  })
})
