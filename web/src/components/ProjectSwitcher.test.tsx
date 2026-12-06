// Tests for the project switcher and project-aware add-app form: All projects by default, picking
// a project is remembered, a deleted project falls back to All, under the list of projects are
// Project settings (a link to /project-settings) and New project (the pop-up), the project picker
// shows only when there are several projects.
// Uses: vitest, @testing-library/react, ProjectSwitcher, AddAppForm, lib/project. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { AddAppForm } from '@/components/AddAppForm'
import { ProjectSwitcher } from '@/components/ProjectSwitcher'
import { ProjectProvider, useProject } from '@/lib/project'

let projects = [
  { id: 1, name: 'My apps', app_count: 2, created_at: '' },
  { id: 2, name: 'Greenleaf', app_count: 3, created_at: '' },
]
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: projects }),
  useCreateProject: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks', () => ({ useAddApp: () => ({ mutate: vi.fn(), isPending: false }) }))

function Current() {
  return <div data-testid="current">{String(useProject().projectId)}</div>
}

function setup(ui: React.ReactNode) {
  return render(
    <MemoryRouter>
      <ProjectProvider>
        {ui}
        <Current />
      </ProjectProvider>
    </MemoryRouter>,
  )
}

beforeEach(() => localStorage.clear())

describe('project switcher', () => {
  it('starts on All projects and remembers the picked project', async () => {
    const user = userEvent.setup()
    setup(<ProjectSwitcher />)
    expect(screen.getByRole('button', { name: 'Switch project' })).toHaveTextContent('All projects')
    await user.click(screen.getByRole('button', { name: 'Switch project' }))
    await user.click(await screen.findByRole('menuitem', { name: /Greenleaf/ }))
    expect(screen.getByTestId('current')).toHaveTextContent('2')
    expect(localStorage.getItem('secflash.project')).toBe('2')
  })

  it('falls back to All projects when the remembered one is gone', () => {
    localStorage.setItem('secflash.project', '9')
    setup(<ProjectSwitcher />)
    expect(screen.getByTestId('current')).toHaveTextContent('null')
  })

  it('has Project settings and New project under the list of projects', async () => {
    const user = userEvent.setup()
    setup(<ProjectSwitcher />)
    await user.click(screen.getByRole('button', { name: 'Switch project' }))
    const items = (await screen.findAllByRole('menuitem')).map((i) => i.textContent?.trim())
    expect(items.slice(-2)).toEqual(['Project settings', 'New project'])
    expect(screen.getByRole('menuitem', { name: 'Project settings' })).toHaveAttribute(
      'href',
      '/project-settings',
    )
    await user.click(screen.getByRole('menuitem', { name: 'New project' }))
    expect(await screen.findByRole('dialog', { name: 'New project' })).toBeInTheDocument()
  })

  it('shows the project picker in Add app only with several projects', () => {
    const { unmount } = setup(<AddAppForm />)
    expect(screen.getByRole('combobox', { name: 'Project' })).toBeInTheDocument()
    unmount()
    projects = projects.slice(0, 1)
    setup(<AddAppForm />)
    expect(screen.queryByRole('combobox', { name: 'Project' })).not.toBeInTheDocument()
  })
})
