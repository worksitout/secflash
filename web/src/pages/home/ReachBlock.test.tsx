// Tests for Home's "Alert delivery": every line fine shrinks to one line that Show
// opens; a line that needs attention keeps the list open and reads as a sentence with its date;
// each line links to where it is fixed, "Set up" for what is missing, and a line without a link
// (a member) shows none; nothing renders before the answer is there.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, ReachBlock. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Reach, ReachLine } from '@/api/hooks-reach'
import { dateOnly } from '@/lib/utils'
import { ReachBlock } from './ReachBlock'

const line = (
  id: string,
  title: string,
  state: ReachLine['state'],
  text: string,
  more: Partial<ReachLine> = {},
): ReachLine => ({ id, title, state, text, at: null, at_style: null, note: '', href: '', ...more })

const NOV_14 = '2026-11-14T09:00:00Z'
const fine: ReachLine[] = [
  line('channel', 'Alert channel', 'ok', 'Email connected, nothing sent yet', {
    href: '/settings/notifications',
  }),
  line('test', 'Test alert', 'ok', 'Last one sent', { at: NOV_14, at_style: 'date' }),
  line('updates', 'Automatic security updates', 'unknown', 'Can’t read on this system'),
  line('unopened', 'Unopened critical alerts', 'ok', 'None', { href: '/alerts' }),
]
const broken: ReachLine[] = [
  line('channel', 'Alert channel', 'attention', 'Discord has failed since', {
    at: NOV_14,
    at_style: 'date',
    note: 'No other channel is connected.',
    href: '?integrations=discord',
  }),
  line('test', 'Test alert', 'attention', 'Last one failed on Discord', {
    at: NOV_14,
    at_style: 'date',
    href: '/alerts',
  }),
  line('backup', 'Backups', 'off', 'No backup is set up', {
    href: '/servers/1#protection-backups',
  }),
  line('unopened', 'Unopened critical alerts', 'attention', '2 critical alerts nobody has opened', {
    href: '/alerts',
  }),
  line('site_watch', 'Site content watch', 'ok', 'On, last look', {
    at: new Date(Date.now() - 600_000).toISOString(),
    at_style: 'ago',
    href: '/monitoring/schedules',
  }),
]

let data: Reach | undefined
vi.mock('@/api/hooks-reach', () => ({ useReach: () => ({ data }) }))

function show(lines: ReachLine[], allOk: boolean) {
  data = { all_ok: allOk, headline: 'Alerts reach you, updates and backups are on.', lines }
  return render(
    <MemoryRouter>
      <ReachBlock />
    </MemoryRouter>,
  )
}

const row = (title: string) => {
  const item = screen.getByText(title).closest('li')
  if (!item) throw new Error(`no row for ${title}`)
  return item
}

describe('ReachBlock', () => {
  it('renders nothing until the answer is there', () => {
    data = undefined
    const { container } = render(
      <MemoryRouter>
        <ReachBlock />
      </MemoryRouter>,
    )
    expect(container).toBeEmptyDOMElement()
  })

  it('is one line when every line is fine, and Show opens the list', async () => {
    show(fine, true)
    expect(screen.getByText('Alerts reach you, updates and backups are on.')).toBeInTheDocument()
    expect(screen.queryByRole('list')).not.toBeInTheDocument()
    expect(screen.queryByRole('heading')).not.toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Show' }))
    expect(screen.getByRole('heading', { name: 'Alert delivery' })).toBeInTheDocument()
    expect(screen.getAllByRole('listitem')).toHaveLength(4)
    expect(row('Test alert')).toHaveTextContent(`Last one sent ${dateOnly(NOV_14)}`)
    expect(row('Automatic security updates')).toHaveTextContent('Not known')

    await userEvent.click(screen.getByRole('button', { name: 'Hide' }))
    expect(screen.queryByRole('list')).not.toBeInTheDocument()
  })

  it('stays open while a line needs attention, with no way to hide it', () => {
    show(broken, false)
    expect(screen.getByRole('heading', { name: 'Alert delivery' })).toBeInTheDocument()
    expect(screen.queryByText(/Alerts reach you/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.getAllByRole('listitem')).toHaveLength(5)
  })

  it('names the failing channel with the date and what follows', () => {
    show(broken, false)
    const channel = row('Alert channel')
    expect(channel).toHaveTextContent(
      `Discord has failed since ${dateOnly(NOV_14)}. No other channel is connected.`,
    )
    expect(channel).toHaveTextContent('Needs attention')
    expect(row('Test alert')).toHaveTextContent(`Last one failed on Discord ${dateOnly(NOV_14)}`)
    expect(row('Unopened critical alerts')).toHaveTextContent('2 critical alerts nobody has opened')
    expect(row('Site content watch')).toHaveTextContent('On, last look 10 minutes ago')
  })

  it('links each line to where it is fixed', () => {
    show(broken, false)
    const link = (title: string) => within(row(title)).getByRole('link')
    expect(link('Alert channel')).toHaveAttribute('href', '/?integrations=discord')
    expect(link('Alert channel')).toHaveTextContent('Open')
    expect(link('Backups')).toHaveAttribute('href', '/servers/1#protection-backups')
    expect(link('Backups')).toHaveTextContent('Set up')
    expect(row('Backups')).toHaveTextContent('No backup is set up')
    expect(row('Backups')).toHaveTextContent('Not set up')
    expect(link('Unopened critical alerts')).toHaveAttribute('href', '/alerts')
    expect(link('Site content watch')).toHaveAttribute('href', '/monitoring/schedules')
  })

  it('shows no link on a line this person cannot change', () => {
    show([line('channel', 'Alert channel', 'off', 'No alert channel is connected')], false)
    expect(within(row('Alert channel')).queryByRole('link')).not.toBeInTheDocument()
  })
})
