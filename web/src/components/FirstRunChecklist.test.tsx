// Tests for the first-run checklist: open steps link to where they are done, done steps say so,
// a member is told an admin has to do the key and integration steps, Hide hides it for you, and
// it is gone once hidden or every step is done.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, AdminOnly (RoleContext),
// FirstRunChecklist. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { FirstRun } from '@/api/hooks-first-run'
import { RoleContext } from '@/components/AdminOnly'
import { FirstRunChecklist } from './FirstRunChecklist'

const step = (id: string, title: string, done: boolean, adminOnly: boolean, href: string) => ({
  id,
  title,
  text: `Why ${title}`,
  done,
  href,
  admin_only: adminOnly,
})

const base: FirstRun = {
  steps: [
    step('google_key', 'Add a Google key', true, true, '?integrations=google'),
    step('alert_channel', 'Connect an alert channel', false, true, '?integrations'),
    step('heartbeat', 'Set up the heartbeat', false, true, '?integrations=heartbeat'),
    step('first_app', 'Add your first app', false, false, '/apps'),
    step('first_report', 'Run your first report', false, false, '/reports'),
  ],
  all_done: false,
  hidden: false,
}

let data: FirstRun | undefined
const mutate = vi.fn()
vi.mock('@/api/hooks-first-run', () => ({
  useFirstRun: () => ({ data }),
  useHideFirstRun: () => ({ mutate, isPending: false }),
}))

function show(admin: boolean) {
  return render(
    <RoleContext.Provider value={admin}>
      <MemoryRouter>
        <FirstRunChecklist />
      </MemoryRouter>
    </RoleContext.Provider>,
  )
}

beforeEach(() => {
  data = base
  mutate.mockClear()
})

describe('first-run checklist', () => {
  it('links each open step for an admin and marks the done ones', () => {
    show(true)
    expect(screen.getByRole('heading', { name: 'Get set up' })).toBeVisible()
    expect(screen.getByText('1 of 5 done')).toBeInTheDocument()
    const steps = within(screen.getByRole('list', { name: 'Setup steps' }))
    const google = steps.getByText('Add a Google key').closest('li') as HTMLElement
    expect(google).toHaveTextContent(': done')
    expect(within(google).queryByRole('link')).toBeNull()
    const channel = steps.getByText('Connect an alert channel').closest('li') as HTMLElement
    // Opens the Integrations pop-up on Home.
    expect(within(channel).getByRole('link', { name: 'Connect' })).toHaveAttribute(
      'href',
      '/?integrations',
    )
    const app = steps.getByText('Add your first app').closest('li') as HTMLElement
    expect(within(app).getByRole('link', { name: 'Add app' })).toHaveAttribute('href', '/apps')
    expect(screen.queryByText('An admin has to do this')).toBeNull()
  })

  it('tells a member an admin has to do the key and integration steps', () => {
    show(false)
    const steps = within(screen.getByRole('list', { name: 'Setup steps' }))
    const heartbeat = steps.getByText('Set up the heartbeat').closest('li') as HTMLElement
    expect(heartbeat).toHaveTextContent('An admin has to do this')
    expect(within(heartbeat).queryByRole('link')).toBeNull()
    expect(screen.getAllByText('An admin has to do this')).toHaveLength(2) // not the done one
    const report = steps.getByText('Run your first report').closest('li') as HTMLElement
    expect(within(report).getByRole('link', { name: 'New report' })).toBeInTheDocument()
  })

  it('hides for you, and is gone when hidden or all done', async () => {
    const { unmount } = show(true)
    await userEvent.click(screen.getByRole('button', { name: 'Hide' }))
    expect(mutate).toHaveBeenCalledWith(true)
    unmount()

    data = { ...base, hidden: true }
    show(true).unmount()
    expect(screen.queryByRole('heading', { name: 'Get set up' })).toBeNull()

    data = { ...base, all_done: true }
    show(true)
    expect(screen.queryByRole('heading', { name: 'Get set up' })).toBeNull()
  })
})
