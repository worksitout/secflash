// Tests for Settings → General: data retention shows the saved window, warns when Forever is
// picked, saves the choice (null for forever), says what the last cleanup removed, locks the
// windows longer than the plan allows, keeps its three lists in closed accordions (a name, then
// its note), and shows a member only the "Admins only" note.
// Uses: vitest, @testing-library/react, GeneralTab, RetentionLists (splitItem), AdminOnly
// (RoleContext). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Retention } from '@/api/hooks-general'
import { RoleContext } from '@/components/AdminOnly'
import { GeneralTab, allowed, cleanupText } from './GeneralTab'
import { splitItem } from './RetentionLists'
import { pickOption } from '@/test/select'

const mutate = vi.fn()
const data: Retention = {
  days: 90,
  max_days: null,
  default: 90,
  raw: [
    { table: 'events', label: 'Activity log', what: 'Log entries older than the window.' },
    { table: 'check_results', label: 'Check results', what: 'What each check saw.' },
  ],
  kept: ['Findings and their history'],
  fixed: ['Sign-in attempts: 30 days'],
  last_cleanup: {
    at: '2026-10-17T03:12:00Z',
    days: 90,
    removed: { events: 40, login_attempts: 2 },
  },
}
vi.mock('@/api/hooks-general', () => ({
  useRetention: () => ({ data, isLoading: false }),
  useSaveRetention: () => ({ mutate, isPending: false }),
}))

// The backup files have their own tests (BackupsCard.test.tsx).
vi.mock('./BackupsCard', () => ({ BackupsCard: () => null }))
// The plan's limits have theirs too (PlanLimitsCard.test.tsx).
vi.mock('./PlanLimitsCard', () => ({ PlanLimitsCard: () => null }))

beforeEach(() => {
  mutate.mockReset()
  data.max_days = null
})

describe('GeneralTab', () => {
  it('saves Forever as null and warns first', async () => {
    const user = userEvent.setup()
    render(<GeneralTab />)
    expect(screen.getByLabelText('Keep raw report data')).toHaveAttribute('data-value', '90')
    expect(screen.queryByText(/database keeps growing/)).not.toBeInTheDocument()
    await pickOption(user, screen.getByLabelText('Keep raw report data'), 'forever')
    expect(screen.getByText(/database keeps growing/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(mutate.mock.calls[0][0]).toBeNull()
  })

  it('locks the windows longer than the plan allows', async () => {
    data.max_days = 90
    render(<GeneralTab />)
    await userEvent.click(screen.getByLabelText('Keep raw report data'))
    const option = (name: RegExp) => screen.getByRole('option', { name })
    expect(option(/^30 days$/)).not.toHaveAttribute('aria-disabled')
    expect(option(/^90 days/)).not.toHaveAttribute('aria-disabled')
    expect(option(/^180 days \(not part of this plan\)$/)).toHaveAttribute('aria-disabled', 'true')
    expect(option(/^Forever \(not part of this plan\)$/)).toHaveAttribute('aria-disabled', 'true')
    expect(allowed('forever', null) && allowed('365', null)).toBe(true)
  })

  it('says what the last cleanup removed', () => {
    expect(cleanupText(data)).toMatch(/removed 40 activity log, 2 sign-in attempts\.$/)
    expect(cleanupText({ ...data, last_cleanup: null })).toMatch(/No cleanup yet/)
  })

  it('keeps the three lists closed until opened, one row per item', async () => {
    const user = userEvent.setup()
    render(<GeneralTab />)
    const names = ['Removed after that time', 'Always kept', 'Fixed, whatever is set here']
    const folds = names.map((name) => screen.getByRole('button', { name: new RegExp(`^${name}`) }))
    for (const fold of folds) {
      expect(fold).toHaveAttribute('aria-expanded', 'false')
      expect(document.getElementById(fold.getAttribute('aria-controls')!)).toHaveAttribute(
        'hidden',
        'until-found',
      )
    }
    await user.click(folds[0])
    expect(folds[0]).toHaveAttribute('aria-expanded', 'true')
    expect(folds[1]).toHaveAttribute('aria-expanded', 'false')
    const list = document.getElementById(folds[0].getAttribute('aria-controls')!)!
    expect(list).not.toHaveAttribute('hidden')
    expect(list.querySelectorAll('dt')).toHaveLength(2)
    expect(screen.getByText('Check results').tagName).toBe('DT')
    expect(screen.getByText('What each check saw.').tagName).toBe('DD')
    // A fixed item is its name, then how long it lives.
    expect(screen.getByText('Sign-in attempts').tagName).toBe('DT')
    expect(screen.getByText('30 days').tagName).toBe('DD')
    expect(screen.getByText('Findings and their history')).toBeInTheDocument()
  })

  it('splits an item into its name and its note', () => {
    expect(splitItem('Threats nothing of yours ever matched (Watching): 90 days')).toEqual({
      name: 'Threats nothing of yours ever matched (Watching)',
      note: '90 days',
    })
    expect(splitItem('Speed runs (the speed trend)')).toEqual({
      name: 'Speed runs',
      note: 'The speed trend',
    })
    expect(splitItem('Scans with their summaries and report scores')).toEqual({
      name: 'Scans with their summaries and report scores',
      note: '',
    })
  })

  it('shows a member only the note', () => {
    render(
      <RoleContext.Provider value={false}>
        <GeneralTab />
      </RoleContext.Provider>,
    )
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Keep raw report data')).not.toBeInTheDocument()
  })
})
