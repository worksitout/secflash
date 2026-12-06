// Tests for the Add app pop-up: five rows in order (Site and repo, Site only, Repo only, Repo zip,
// Mobile build), all closed at first; a row opens its form in place with the cursor in its first
// field, and opening another closes it. Site and repo sends the address and the repo in one
// request. The two GitHub rows say when GitHub isn't connected, then open on the token step in
// place, and are locked for members; no explainer lines.
// Uses: vitest, @testing-library/react, AddAppDialog, lib/project. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { AddAppButton } from '@/components/AddAppDialog'
import { ProjectProvider } from '@/lib/project'
import { pickOption } from '@/test/select'

let admin = true
let githubSet = true
const mutate = vi.fn()
vi.mock('@/components/AdminOnly', () => ({ useIsAdmin: () => admin }))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: [{ id: 1, name: 'My apps', app_count: 0, created_at: '' }] }),
  useGithubRepos: () => ({ data: [{ full_name: 'owner/shop' }], isLoading: false }),
}))
vi.mock('@/api/hooks-repos', () => ({
  useRepos: () => ({ data: [{ full_name: 'owner/shop' }], isLoading: false }),
}))
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({ isLoading: false, data: { secrets_set: { github_token: githubSet } } }),
  useSaveSettings: () => ({ mutateAsync: vi.fn() }),
  useIntegrationTest: () => ({ mutateAsync: vi.fn() }),
}))
vi.mock('@/api/hooks', () => ({
  useAddApp: () => ({ mutate, isPending: false }),
  useRefreshAll: () => () => undefined,
}))
vi.mock('@/api/hooks-limits', () => ({ useLimits: () => ({ data: { upload_mb: 200 } }) }))
vi.mock('@/api/uploads', async (original) => ({
  ...(await original<typeof import('@/api/uploads')>()),
  useSendUpload: () => ({ mutate: vi.fn(), isPending: false }),
}))

const LABELS = ['Site and repo', 'Site only', 'Repo only', 'Repo zip', 'Mobile build']

async function open() {
  const user = userEvent.setup()
  render(
    <MemoryRouter>
      <ProjectProvider>
        <AddAppButton />
      </ProjectProvider>
    </MemoryRouter>,
  )
  await user.click(screen.getByRole('button', { name: /Add app/ }))
  return user
}

/** A row's header button, by the start of its words. */
function row(label: string) {
  return screen.getByRole('button', { name: new RegExp(`^${label}`) })
}

beforeEach(() => {
  admin = true
  githubSet = true
  mutate.mockReset()
})

describe('Add app pop-up', () => {
  it('lists the five rows in order, all closed, with no explainer lines', async () => {
    await open()
    const dialog = screen.getByRole('dialog', { name: 'Add app' })
    const rows = within(dialog)
      .getAllByRole('button')
      .filter((b) => b.hasAttribute('aria-expanded'))
    expect(rows.map((b) => b.textContent)).toEqual(LABELS)
    for (const b of rows) expect(b).toHaveAttribute('aria-expanded', 'false')
    expect(within(dialog).queryByRole('region')).toBeNull()
    expect(within(dialog).queryByRole('button', { name: /Back/ })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: /Website/ })).toBeNull()
  })

  it('opens a row in place with the cursor in its first field; another row closes it', async () => {
    const user = await open()
    await user.click(row('Site only'))
    expect(row('Site only')).toHaveAttribute('aria-expanded', 'true')
    const site = screen.getByRole('region', { name: 'Site only' })
    expect(within(site).getByRole('textbox', { name: 'Address' })).toHaveFocus()
    expect(within(site).queryByRole('combobox', { name: 'Repo' })).toBeNull()
    for (const label of LABELS) expect(row(label)).toBeInTheDocument()

    await user.click(row('Repo only'))
    expect(row('Site only')).toHaveAttribute('aria-expanded', 'false')
    expect(screen.getAllByRole('region')).toHaveLength(1)
    const repo = screen.getByRole('region', { name: 'Repo only' })
    expect(within(repo).getByRole('combobox', { name: 'Repo' })).toHaveFocus()
    expect(within(repo).queryByRole('textbox', { name: 'Address' })).toBeNull()
    expect(screen.getByRole('dialog', { name: 'Add app' })).toBeInTheDocument()

    await user.click(row('Repo only'))
    expect(screen.queryByRole('region')).toBeNull()
  })

  it('moves between the rows with the arrow keys', async () => {
    const user = await open()
    row('Site and repo').focus()
    await user.keyboard('{ArrowDown}')
    expect(row('Site only')).toHaveFocus()
    await user.keyboard('{End}')
    expect(row('Mobile build')).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(screen.getByRole('region', { name: 'Mobile build' })).toBeInTheDocument()
  })

  it('Site and repo sends the address and the repo as one app', async () => {
    const user = await open()
    await user.click(row('Site and repo'))
    const both = screen.getByRole('region', { name: 'Site and repo' })
    const address = within(both).getByRole('textbox', { name: 'Address' })
    expect(address).toHaveFocus()
    await user.type(address, 'https://shop.example')
    await user.click(within(both).getByRole('button', { name: /Add app/ }))
    expect(within(both).getByRole('alert')).toHaveTextContent('Pick a repo first.')
    expect(mutate).not.toHaveBeenCalled()
    await pickOption(user, within(both).getByRole('combobox', { name: 'Repo' }), 'owner/shop')
    expect(within(both).getByRole('textbox', { name: 'Name' })).toHaveAttribute(
      'placeholder',
      'shop.example',
    )
    await user.click(within(both).getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate).toHaveBeenCalledWith(
      {
        url: 'https://shop.example',
        repo: 'owner/shop',
        repoHost: 'github',
        name: '',
        projectId: 1,
      },
      expect.anything(),
    )
  })

  it('offers a repo as a zip and a mobile build, each with a place for the file', async () => {
    const user = await open()
    await user.click(row('Repo zip'))
    const zip = screen.getByRole('region', { name: 'Repo zip' })
    expect(within(zip).getByRole('button', { name: /Drop the repo’s \.zip here/ })).toBeEnabled()
    expect(zip).toHaveTextContent('The file is deleted when its scan ends.')
    expect(within(zip).getByRole('button', { name: 'Upload' })).toBeDisabled()
    await user.click(row('Mobile build'))
    const build = screen.getByRole('region', { name: 'Mobile build' })
    expect(within(build).getByRole('button', { name: /Drop an \.apk or \.ipa here/ })).toBeEnabled()
    expect(build).toHaveTextContent('never installed or run')
  })

  it('says on both GitHub rows when GitHub isn’t connected, and asks for the token in place', async () => {
    githubSet = false
    const user = await open()
    expect(row('Site and repo')).toHaveTextContent('GitHub isn’t connected')
    expect(row('Repo only')).toHaveTextContent('GitHub isn’t connected')
    expect(row('Site only')).not.toHaveTextContent('GitHub')
    for (const label of ['Site and repo', 'Repo only']) {
      await user.click(row(label))
      const panel = screen.getByRole('region', { name: new RegExp(`^${label}`) })
      expect(within(panel).getByLabelText('Token')).toHaveFocus()
      expect(within(panel).getByRole('button', { name: 'Save and test' })).toBeInTheDocument()
      expect(within(panel).queryByRole('combobox', { name: 'Repo' })).toBeNull()
      expect(within(panel).queryByRole('textbox', { name: 'Address' })).toBeNull()
    }
  })

  it('locks both GitHub rows for a member; the rest stay open to them', async () => {
    admin = false
    const user = await open()
    for (const label of ['Site and repo', 'Repo only']) {
      expect(row(label)).toBeDisabled()
      expect(row(label)).toHaveTextContent('Admins only')
    }
    for (const label of ['Site only', 'Repo zip', 'Mobile build']) expect(row(label)).toBeEnabled()
    await user.click(row('Site only'))
    expect(screen.getByRole('textbox', { name: 'Address' })).toBeInTheDocument()
  })
})
