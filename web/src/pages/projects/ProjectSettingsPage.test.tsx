// Tests for the Project settings page: the project select starts on the picked project (with All
// projects: the pinned one, else the first) and picking another switches the picked project for
// the whole app; name, description and colour are saved together; Pin and Unpin; Delete asks first, then moves the
// project to Trash and picks another, is hidden from a member and on the last project; New
// project opens the pop-up and picks the project it made; no explainer lines.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, ProjectSettingsPage,
// lib/project. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { ProjectProvider } from '@/lib/project'
import ProjectSettingsPage from './ProjectSettingsPage'

type Done = { onSuccess?: (data?: unknown) => void }
const update = vi.fn()
const pin = vi.fn()
const create = vi.fn((_body: unknown, done: Done) => done.onSuccess?.({ id: 4, name: 'Clients' }))
const trash = vi.fn((_what: unknown, done: Done) => done.onSuccess?.())
let admin = true
let projects: { isLoading?: boolean; data?: unknown[] } = {}

const LIST = [
  { id: 1, name: 'Benchmarks', description: 'Test repos.', color: 'violet', pinned: false },
  { id: 2, name: 'Clarities', description: 'Our own products.', color: 'pink', pinned: true },
  { id: 3, name: 'Mellow Dune', description: '', color: 'green', pinned: false },
]

vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => projects,
  useUpdateProject: () => ({ mutate: update, isPending: false }),
  usePinProject: () => ({ mutate: pin, isPending: false }),
  useCreateProject: () => ({ mutate: create, isPending: false }),
}))
vi.mock('@/api/hooks-trash', () => ({
  useMoveToTrash: () => ({ mutate: trash, isPending: false }),
  useRestoreFromTrash: () => ({ mutate: vi.fn(), isPending: false }),
  useRenameApp: () => ({ mutate: vi.fn(), isPending: false }),
  useRenameReport: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks', () => ({ useAppAction: () => ({ mutate: vi.fn(), isPending: false }) }))
vi.mock('@/api/hooks-pins', () => ({
  usePinnedApps: () => new Set<number>(),
  usePinApp: () => ({ mutate: vi.fn() }),
}))
vi.mock('@/components/DuplicateAppDialog', () => ({ DuplicateAppDialog: () => null }))
vi.mock('@/components/AdminOnly', () => ({
  useIsAdmin: () => admin,
  AdminOnlyHint: () => null,
}))

function setup(picked: number | null = null) {
  localStorage.clear()
  if (picked !== null) localStorage.setItem('secflash.project', String(picked))
  return render(
    <MemoryRouter>
      <ProjectProvider>
        <ProjectSettingsPage />
      </ProjectProvider>
    </MemoryRouter>,
  )
}

const select = () => screen.getByRole('combobox', { name: 'Project' })

describe('project settings page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    admin = true
    projects = { data: LIST }
  })

  it('starts on the picked project, with its values', () => {
    const { container } = setup(3)
    expect(screen.getByRole('heading', { level: 1, name: 'Project settings' })).toBeInTheDocument()
    expect(select()).toHaveTextContent('Mellow Dune')
    expect(screen.getByLabelText('Name')).toHaveValue('Mellow Dune')
    expect(screen.getByLabelText('Description')).toHaveValue('')
    expect(screen.getByRole('radio', { name: 'Green' })).toBeChecked()
    // Labels only: no explainer line anywhere on the page.
    expect(container.querySelector('p')).toBeNull()
  })

  it('starts on the pinned project with All projects, else on the first', () => {
    const { unmount } = setup()
    expect(select()).toHaveTextContent('Clarities')
    unmount()
    projects = { data: LIST.map((p) => ({ ...p, pinned: false })) }
    setup()
    expect(select()).toHaveTextContent('Benchmarks')
  })

  it('lists every project and switches the picked project for the whole app', async () => {
    const user = userEvent.setup()
    setup(2)
    await user.click(select())
    const options = await screen.findAllByRole('option')
    expect(options.map((o) => o.textContent)).toEqual(LIST.map((p) => p.name))
    await user.click(screen.getByRole('option', { name: 'Benchmarks' }))
    expect(localStorage.getItem('secflash.project')).toBe('1')
    expect(select()).toHaveTextContent('Benchmarks')
    expect(screen.getByLabelText('Name')).toHaveValue('Benchmarks')
    expect(screen.getByRole('radio', { name: 'Violet' })).toBeChecked()
  })

  it('saves name, description and colour together', async () => {
    const user = userEvent.setup()
    setup(2)
    const save = screen.getByRole('button', { name: 'Save' })
    expect(save).toBeDisabled() // nothing changed yet
    await user.clear(screen.getByLabelText('Name'))
    await user.type(screen.getByLabelText('Name'), ' Clarity ')
    await user.clear(screen.getByLabelText('Description'))
    await user.click(screen.getByRole('radio', { name: 'Green' }))
    await user.click(save)
    expect(update.mock.calls[0][0]).toEqual({
      id: 2,
      name: 'Clarity',
      description: '',
      color: 'green',
    })
  })

  it('pins a project and unpins the pinned one', async () => {
    const user = userEvent.setup()
    const { unmount } = setup(3)
    expect(screen.queryByRole('button', { name: 'Unpin' })).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Pin' }))
    expect(pin.mock.calls[0][0]).toEqual({ id: 3, pinned: true })
    unmount()

    setup(2)
    expect(screen.queryByRole('button', { name: 'Pin' })).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Unpin' }))
    expect(pin.mock.calls[1][0]).toEqual({ id: 2, pinned: false })
  })

  it('asks once before Delete, and does not delete on the first click', async () => {
    const user = userEvent.setup()
    setup(3)
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete Mellow Dune?' })
    expect(within(dialog).getByText('Its apps move to Trash with it.')).toBeInTheDocument()
    expect(trash).not.toHaveBeenCalled()
  })

  it('does not delete when the confirm is cancelled', async () => {
    const user = userEvent.setup()
    setup(3)
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete Mellow Dune?' })
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(trash).not.toHaveBeenCalled()
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(select()).toHaveTextContent('Mellow Dune')
  })

  it('moves the project to Trash once confirmed and falls back to another project', async () => {
    const user = userEvent.setup()
    setup(3)
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete Mellow Dune?' })
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(trash.mock.calls[0][0]).toEqual({ kind: 'project', id: 3 })
    // The pinned project is the one left picked.
    expect(localStorage.getItem('secflash.project')).toBe('2')
    expect(select()).toHaveTextContent('Clarities')
  })

  it('keeps Delete from a member and from the last project', () => {
    admin = false
    const { unmount } = setup(3)
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Pin' })).toBeInTheDocument()
    unmount()

    admin = true
    projects = { data: LIST.slice(0, 1) }
    setup(1)
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull()
  })

  it('opens the New project pop-up and picks the project it made', async () => {
    const user = userEvent.setup()
    setup(2)
    await user.click(screen.getByRole('button', { name: 'New project' }))
    const dialog = await screen.findByRole('dialog', { name: 'New project' })
    await user.type(within(dialog).getByLabelText('Name'), 'Clients')
    await user.click(within(dialog).getByRole('button', { name: 'Create project' }))
    expect(create.mock.calls[0][0]).toEqual({ name: 'Clients', description: '', color: 'blue' })
    expect(localStorage.getItem('secflash.project')).toBe('4')
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('has only the title and New project when there is no project', () => {
    projects = { data: [] }
    setup()
    expect(screen.getByRole('heading', { level: 1, name: 'Project settings' })).toBeInTheDocument()
    expect(screen.queryByRole('combobox')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
  })
})
