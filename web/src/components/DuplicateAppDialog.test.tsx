// Tests for Duplicate app: the pop-up starts with an empty address, "<name> (copy)" and the same
// project, sends what was typed, says what a member's copy leaves out, and names the settings the
// API left out after saving.
// Uses: vitest, @testing-library/react, DuplicateAppDialog, AdminOnly (RoleContext). Used by:
// `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { RoleContext } from '@/components/AdminOnly'
import { DuplicateAppButton, MEMBER_COPY_NOTE } from '@/components/DuplicateAppDialog'
import { pickOption } from '@/test/select'

const mutate = vi.fn()
const toastSuccess = vi.fn()
vi.mock('sonner', () => ({ toast: { success: (t: string) => toastSuccess(t), error: vi.fn() } }))
vi.mock('@/api/hooks-apps', () => ({ useDuplicateApp: () => ({ mutate, isPending: false }) }))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({
    data: [
      { id: 1, name: 'My apps', app_count: 2, created_at: '' },
      { id: 2, name: 'Greenleaf', app_count: 3, created_at: '' },
    ],
  }),
}))

const app = { id: 7, name: 'Shop', project_id: 2, url: 'https://shop.example' } as App

function setup(admin = true) {
  return render(
    <MemoryRouter>
      <RoleContext.Provider value={admin}>
        <DuplicateAppButton app={app} />
      </RoleContext.Provider>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  mutate.mockReset()
  toastSuccess.mockReset()
})

describe('DuplicateAppDialog', () => {
  it('starts with an empty address, the copy name and the same project', async () => {
    const user = userEvent.setup()
    setup()
    await user.click(screen.getByRole('button', { name: /Duplicate/ }))
    expect(screen.getByLabelText('Address')).toHaveValue('')
    expect(screen.getByLabelText('Name')).toHaveValue('Shop (copy)')
    expect(screen.getByLabelText('Project')).toHaveAttribute('data-value', '2')
    // No address yet: nothing to save.
    const save = screen.getAllByRole('button', { name: /Duplicate/ }).at(-1)!
    expect(save).toBeDisabled()
    expect(screen.queryByText(MEMBER_COPY_NOTE)).toBeNull()
  })

  it('sends the new address, name and project', async () => {
    const user = userEvent.setup()
    setup()
    await user.click(screen.getByRole('button', { name: /Duplicate/ }))
    await user.type(screen.getByLabelText('Address'), 'https://staging.shop.example')
    await pickOption(user, screen.getByLabelText('Project'), '1')
    await user.click(screen.getAllByRole('button', { name: /Duplicate/ }).at(-1)!)
    expect(mutate).toHaveBeenCalledWith(
      { url: 'https://staging.shop.example', name: 'Shop (copy)', project_id: 1 },
      expect.anything(),
    )
  })

  it('tells a member what their copy leaves out', async () => {
    const user = userEvent.setup()
    setup(false)
    await user.click(screen.getByRole('button', { name: /Duplicate/ }))
    expect(screen.getByText(MEMBER_COPY_NOTE)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Address'), 'https://copy.shop.example')
    await user.click(screen.getAllByRole('button', { name: /Duplicate/ }).at(-1)!)
    const opts = mutate.mock.calls[0][1] as { onSuccess: (a: unknown) => void }
    opts.onSuccess({ id: 9, name: 'Shop (copy)', not_copied: ['pages to scan', 'test login'] })
    expect(toastSuccess).toHaveBeenCalledWith(
      'Shop (copy) added. Not copied (admins only): pages to scan, test login.',
    )
  })
})
