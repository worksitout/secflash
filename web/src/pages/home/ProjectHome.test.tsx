// Tests for Home with a project picked: the project header (colour mark, name, description)
// takes the place of the "Home" title over Home's content, there is no tab row and no link to a
// Projects list: the old /?tab=settings opens the Project settings page. With All projects
// picked Home has its own title and no project header. The header's Pin button says Pinned on
// the project Home opens on, and one click pins or unpins it.
// Uses: vitest, @testing-library/react, react-router (MemoryRouter, Routes), HomePage, lib/project.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import { ProjectProvider } from '@/lib/project'
import HomePage from './HomePage'

const projects = [
  { id: 1, name: 'My apps', description: '', color: 'blue', pinned: false, app_count: 1 },
  {
    id: 2,
    name: 'Clarities',
    description: 'Our own products.',
    color: 'pink',
    pinned: true,
    app_count: 3,
  },
]

vi.mock('@/api/hooks', () => ({
  useHome: () => ({
    data: { top_fixes: [], apps: [{ app: { id: 7, name: 'Shop' } }], events: [] },
  }),
}))
const pinMutate = vi.fn()
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: projects }),
  usePinProject: () => ({ mutate: pinMutate, isPending: false }),
}))
vi.mock('@/components/AppAccordion', () => ({
  AppAccordion: () => <div data-testid="app-rows" />,
  AppRowsSkeleton: () => null,
}))
vi.mock('@/components/NewScanDialog', () => ({
  NewScanButton: () => <button type="button">New report</button>,
}))
vi.mock('@/components/AddAppDialog', () => ({
  AddAppButton: () => <button type="button">Add app</button>,
}))
vi.mock('@/components/FirstRunChecklist', () => ({ FirstRunChecklist: () => null }))
vi.mock('@/pages/monitoring/ThreatsLine', () => ({ ThreatsLine: () => null }))
vi.mock('./ReachBlock', () => ({ ReachBlock: () => null }))
vi.mock('@/pages/mcp/WaitingBanner', () => ({ McpWaitingOnHome: () => null }))

function setup(picked: number | null, at = '/') {
  localStorage.clear()
  if (picked !== null) localStorage.setItem('secflash.project', String(picked))
  return render(
    <MemoryRouter initialEntries={[at]}>
      <ProjectProvider>
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/project-settings" element={<p>The Project settings page</p>} />
        </Routes>
      </ProjectProvider>
    </MemoryRouter>,
  )
}

describe('home with a project picked', () => {
  it('is plain Home with All projects: its own title, no project header', () => {
    setup(null)
    expect(screen.getByRole('heading', { level: 1, name: 'Home' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Project' })).toBeNull()
    expect(screen.queryByTestId('project-mark')).toBeNull()
    expect(screen.getByRole('heading', { name: 'Top fixes' })).toBeInTheDocument()
  })

  it('shows the project header over the same Home content', () => {
    setup(2)
    const title = screen.getByRole('heading', { level: 1, name: 'Clarities' })
    expect(within(title).getByTestId('project-mark')).toHaveAttribute('data-color', 'pink')
    expect(screen.getByText('Our own products.')).toBeInTheDocument()
    expect(screen.queryByRole('heading', { level: 1, name: 'Home' })).toBeNull()
    // No Projects list to go back to.
    expect(screen.queryByRole('link', { name: 'Projects' })).toBeNull()
    // Home's own content and actions stay.
    expect(screen.getByRole('heading', { name: 'Top fixes' })).toBeInTheDocument()
    expect(screen.getByTestId('app-rows')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'New report' })).toBeInTheDocument()
  })

  it('has no tab row', () => {
    setup(2)
    expect(screen.queryByRole('navigation', { name: 'Project' })).toBeNull()
  })

  it('leaves the description out when the project has none', () => {
    setup(1)
    expect(screen.getByRole('heading', { level: 1, name: 'My apps' })).toBeInTheDocument()
    expect(screen.queryByText('Our own products.')).toBeNull()
  })

  it('says Pinned on the project Home opens on, and unpins it in one click', async () => {
    setup(2)
    const pin = screen.getByRole('button', { name: 'Pinned' })
    expect(pin).toHaveAttribute('aria-pressed', 'true')
    await userEvent.click(pin)
    expect(pinMutate).toHaveBeenCalledWith({ id: 2, pinned: false }, expect.anything())
  })

  it('offers Pin on a project that is not pinned, and none on All projects', async () => {
    const first = setup(1)
    await userEvent.click(screen.getByRole('button', { name: 'Pin' }))
    expect(pinMutate).toHaveBeenLastCalledWith({ id: 1, pinned: true }, expect.anything())
    first.unmount()
    setup(null)
    expect(screen.queryByRole('button', { name: /^Pin/ })).toBeNull()
  })

  it('falls back to plain Home when the picked project is gone', () => {
    setup(9)
    expect(screen.getByRole('heading', { level: 1, name: 'Home' })).toBeInTheDocument()
  })

  it.each([null, 2])(
    'opens Project settings from the old /?tab=settings (picked: %s)',
    (picked) => {
      setup(picked, '/?tab=settings')
      expect(screen.getByText('The Project settings page')).toBeInTheDocument()
      expect(screen.queryByRole('heading', { name: 'Top fixes' })).toBeNull()
    },
  )
})
