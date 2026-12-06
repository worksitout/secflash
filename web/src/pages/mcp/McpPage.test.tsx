// Tests for McpPage: the second sidebar (the Connect group, then Defaults, Approvals) follows
// ?tab= and ?part=, the old #approvals anchor still opens Approvals and the old ?tab=prompts
// goes to the Agent prompts page; the
// Approvals entry carries the waiting count, a banner says so elsewhere, and the list shows exactly
// what will run with Approve and Deny; a member sees no Approvals entry; the Connect group is three
// entries in this order (?part=): Connect a client (a sub-tab per client, ?client=, with the one-line Claude Code sign-in, the
// one-click Cursor / VS Code installs with no token in them, the token fallback and the CI workflow
// with the token as a secret), Copy prompt for agent (the prompt, with Copy) and Tokens (the list
// of connections, and Create a token opening the form above it, ?new=1, starting from the MCP
// defaults; the new token is shown once in a pop-up); the old Connections addresses
// (?tab=connections, #tokens) land on Tokens; Defaults saves the mix
// for new connections (an admin) and shows the reference table of what each preset does; apps a
// danger-zone token approved over MCP are listed under Approvals with Confirm.
// Uses: vitest, @testing-library/react, testCatalogue. Used by: `pnpm test`.
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import { RoleContext } from '@/components/AdminOnly'
import { McpPage } from './McpPage'
import { catalogue } from './testCatalogue'

const answer = vi.fn()
const saveDefaults = vi.fn()
const create = vi.fn()
const soon = new Date(Date.now() + 23 * 3600_000).toISOString()
const before = new Date(Date.now() - 600_000).toISOString()
let isAdmin = true
let pending: Record<string, unknown>[] = []
let approvedApps: Record<string, unknown>[] = []
const confirmApp = vi.fn()

const approval = (over: Record<string, unknown>) => ({
  id: 3,
  token_id: 1,
  token_name: 'Claude Code',
  tool: 'run_scan',
  tool_label: 'Start reports',
  group: 'scan',
  note: 'look-only · max 5 an hour',
  arguments: { app_id: 1, checks: ['headers', 'tls'] },
  status: 'pending',
  created_at: before,
  expires_at: soon,
  decided_at: null,
  error: null,
  result_preview: null,
  ...over,
})

vi.mock('@/api/hooks', () => ({ useMe: () => ({ data: { id: 1, is_admin: isAdmin } }) }))
vi.mock('@/api/hooks-mcp', () => ({
  useMcpTokens: () => ({ data: [], isLoading: false }),
  useMcpCatalogue: () => ({ data: catalogue, isLoading: false }),
  useCreateMcpToken: () => ({ mutate: create, isPending: false }),
  useRevokeMcpToken: () => ({ mutate: vi.fn(), isPending: false }),
  useSetMcpAccess: () => ({ mutate: vi.fn(), isPending: false }),
  useMcpDefaults: () => ({
    data: {
      scope: 'read',
      modes: catalogue.presets[0].modes,
      summary: 'read only',
      preselect: { scope: 'careful', modes: catalogue.presets[1].modes },
    },
    isLoading: false,
  }),
  useSetMcpDefaults: () => ({ mutate: saveDefaults, isPending: false }),
  useMcpApprovals: (enabled = true) => ({
    data: enabled
      ? {
          pending,
          recent: [
            approval({
              id: 2,
              tool: 'add_app',
              status: 'failed',
              decided_at: before,
              error: 'This token added apps 10 times in the last hour. Wait a bit.',
            }),
          ],
          mcp_approved_apps: approvedApps,
        }
      : undefined,
    isLoading: false,
  }),
  useAnswerApproval: () => ({ mutate: answer, isPending: false }),
  useConfirmMcpApp: () => ({ mutate: confirmApp, isPending: false }),
}))

function show(at = '/mcp') {
  render(
    <RoleContext.Provider value={isAdmin}>
      <MemoryRouter initialEntries={[at]}>
        <McpPage />
      </MemoryRouter>
    </RoleContext.Provider>,
  )
}

// The client tabs inside Connect a client.
const tab = (name: RegExp) => screen.getByRole('tab', { name })
const open = (name: RegExp) => fireEvent.mouseDown(tab(name), { button: 0 })
// The page's second sidebar.
const nav = () => within(screen.getByRole('navigation', { name: 'MCP' }))
const entry = (name: RegExp) => nav().getByRole('button', { name })
const go = (name: RegExp) => fireEvent.click(entry(name))
const isOpen = (name: RegExp) => expect(entry(name)).toHaveAttribute('aria-current', 'page')

describe('McpPage', () => {
  beforeEach(() => {
    answer.mockReset()
    saveDefaults.mockReset()
    create.mockReset()
    isAdmin = true
    pending = [approval({})]
    approvedApps = []
    confirmApp.mockReset()
  })

  it('shows no Approved over MCP card when no app waits for a confirm', () => {
    show('/mcp?tab=approvals')
    expect(screen.queryByText('Approved over MCP')).not.toBeInTheDocument()
  })

  it('confirms an app a danger-zone token approved', () => {
    approvedApps = [
      {
        id: 4,
        name: 'Staging shop',
        url: 'https://staging.example',
        token_name: 'Staging agent',
        approved_at: before,
      },
    ]
    show('/mcp?tab=approvals')
    const list = screen.getByRole('list', { name: 'Apps approved over MCP' })
    expect(within(list).getByText('Staging shop')).toBeInTheDocument()
    expect(within(list).getByText(/approved by Staging agent/)).toBeInTheDocument()
    fireEvent.click(within(list).getByRole('button', { name: 'Confirm' }))
    expect(confirmApp.mock.calls[0][0]).toBe(4)
  })

  it('opens on Connect a client, with the waiting count on Approvals and a banner', () => {
    show()
    expect(nav().queryByRole('button', { name: /Connections/ })).toBeNull()
    expect(nav().getByText('Connect')).toBeInTheDocument()
    const entries = nav().getAllByRole('button')
    expect(entries.map((t) => t.textContent?.trim())).toEqual([
      'Connect a client',
      'Copy prompt for agent',
      'Tokens',
      'Defaults',
      'Approvals 1',
    ])
    isOpen(/Connect a client/)
    expect(entry(/Approvals/)).toHaveAccessibleName('Approvals 1 waiting')
    expect(screen.getByRole('status')).toHaveTextContent('1 call waits for your OK')
    fireEvent.click(screen.getByRole('button', { name: 'Review' }))
    isOpen(/Approvals/)
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('shows no banner when nothing waits', () => {
    pending = []
    show()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    expect(entry(/Approvals/)).toHaveAccessibleName('Approvals')
  })

  it('lists what waits for approval with exactly what will run, also from the old anchor', () => {
    show('/mcp#approvals')
    isOpen(/Approvals/)
    expect(screen.getByText(/asks to run/)).toBeInTheDocument()
    expect(screen.getByText('app_id')).toBeInTheDocument()
    expect(screen.getByText('["headers","tls"]')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(answer.mock.calls[0][0]).toEqual({ id: 3, approve: true })
    fireEvent.click(screen.getByRole('button', { name: 'Deny' }))
    expect(answer.mock.calls[1][0]).toEqual({ id: 3, approve: false })
    expect(screen.getByText('Approved, didn’t run')).toBeInTheDocument()
    expect(screen.getByText(/10 times in the last hour/)).toBeInTheDocument()
  })

  it('gives a member no Approvals entry and no banner', () => {
    isAdmin = false
    show('/mcp?tab=approvals')
    expect(nav().queryByRole('button', { name: /Approvals/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    isOpen(/Connect a client/)
  })

  it('switches places and keeps the place in the URL', () => {
    show('/mcp?tab=defaults')
    isOpen(/Defaults/)
    go(/Connect a client/)
    isOpen(/Connect a client/)
    expect(entry(/Defaults/)).not.toHaveAttribute('aria-current')
    expect(tab(/Claude Code/)).toHaveAttribute('aria-selected', 'true')
    go(/Defaults/)
    expect(screen.getByText('Defaults for new connections')).toBeInTheDocument()
  })

  it("puts the three parts of Connect in the sidebar, in the owner's order", () => {
    show('/mcp?tab=connect')
    expect(screen.queryByRole('tablist', { name: 'Connect' })).toBeNull()
    // Opens on the first; the other two are not on screen until picked.
    isOpen(/Connect a client/)
    expect(screen.getByRole('tablist', { name: 'Client' })).toBeInTheDocument()
    expect(screen.queryByText(/Add the SecFlash MCP server for me/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Create token' })).toBeNull()
  })

  it('shows the prompt for an agent, with Copy, on its own entry', () => {
    show('/mcp?tab=connect')
    go(/Copy prompt for agent/)
    isOpen(/Copy prompt for agent/)
    expect(screen.getByRole('heading', { name: 'A prompt for your agent' })).toBeInTheDocument()
    expect(screen.getByText(/tells you how to sign in/)).toBeInTheDocument()
    const url = `${window.location.origin}/api/mcp`
    const prompt = screen.getByText(/Add the SecFlash MCP server for me/)
    expect(prompt).toBeVisible()
    expect(prompt).toHaveTextContent(`claude mcp add --transport http --scope user secflash ${url}`)
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument()
    expect(screen.queryByRole('tablist', { name: 'Client' })).toBeNull()
  })

  it('sends the old Agent prompts link to the Agent prompts page', () => {
    render(
      <RoleContext.Provider value={isAdmin}>
        <MemoryRouter initialEntries={['/mcp?tab=prompts']}>
          <Routes>
            <Route path="/mcp" element={<McpPage />} />
            <Route path="/agent-prompts" element={<p>Agent prompts page</p>} />
          </Routes>
        </MemoryRouter>
      </RoleContext.Provider>,
    )
    expect(screen.getByText('Agent prompts page')).toBeInTheDocument()
  })

  it('lists the connections on Tokens, with Create a token above them', async () => {
    show('/mcp?tab=connect&part=token')
    isOpen(/Tokens/)
    expect(screen.getByText('Connections')).toBeInTheDocument()
    expect(screen.getByText(/Nothing connected yet/)).toBeInTheDocument()
    // The form opens on the page, not in a pop-up, above the list.
    expect(screen.queryByRole('heading', { name: 'New MCP token' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Create a token/ }))
    const form = screen.getByRole('heading', { name: 'New MCP token' })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(
      form.compareDocumentPosition(screen.getByText('Connections')) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Create a token/ })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('heading', { name: 'New MCP token' })).toBeNull()
    expect(screen.getByRole('button', { name: /Create a token/ })).toBeInTheDocument()
  })

  it.each(['/mcp?tab=connections', '/mcp#tokens'])('takes the old address %s to Tokens', (at) => {
    show(at)
    isOpen(/Tokens/)
    expect(screen.getByText('Connections')).toBeInTheDocument()
  })

  it('makes a token from the MCP defaults, and shows it once', () => {
    show('/mcp?tab=connect&part=token&new=1')
    isOpen(/Tokens/)
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByRole('heading', { name: 'New MCP token' })).toBeInTheDocument()
    expect(screen.getByText(/One token per client/)).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveValue('Claude Code')
    expect(screen.getByLabelText('Expires')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Careful' })).toHaveAttribute('aria-pressed', 'true')
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'CI' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }))
    expect(create.mock.calls[0][0]).toMatchObject({ name: 'CI', scope: 'careful' })

    // The new token is shown once, in a pop-up; Done closes it and the form, back to the list.
    act(() => create.mock.calls[0][1].onSuccess({ token: 'sfm_secret123' }))
    const dialog = screen.getByRole('dialog', { name: 'Token created' })
    expect(within(dialog).getByText('sfm_secret123')).toBeInTheDocument()
    expect(within(dialog).getByText(/it is never shown again/)).toBeInTheDocument()
    expect(within(dialog).getByRole('link', { name: 'Add to Cursor' })).toBeInTheDocument()
    expect(within(dialog).getByRole('link', { name: 'Add to VS Code' })).toBeInTheDocument()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.queryByText('sfm_secret123')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Create token' })).toBeNull()
    expect(screen.getByRole('button', { name: /Create a token/ })).toBeInTheDocument()
    expect(screen.getByText('Connections')).toBeInTheDocument()
  })

  it('keeps the picked client when moving between the three parts', () => {
    show('/mcp?tab=connect&client=cursor')
    go(/Tokens/)
    go(/Connect a client/)
    expect(tab(/Cursor/)).toHaveAttribute('aria-selected', 'true')
  })

  it('leads Claude Code with the one-line sign-in and the token fallback', () => {
    show('/mcp?tab=connect')
    const url = `${window.location.origin}/api/mcp`
    expect(
      screen.getByText(`claude mcp add --transport http --scope user secflash ${url}`),
    ).toBeInTheDocument()
    // jsdom runs at http://localhost:3000: a this-computer address, so the note says so.
    expect(screen.getByText(/can only be reached from this computer\./)).toBeInTheDocument()
    // The other way, a small container of its own; Show opens its code under the row. The
    // prompt is not here any more: it has its own entry.
    expect(screen.queryByRole('heading', { name: 'A prompt for your agent' })).toBeNull()
    expect(screen.getByRole('heading', { name: 'Use a token instead' })).toBeInTheDocument()
    expect(screen.getByText(/--header "Authorization: Bearer <token>"/)).not.toBeVisible()
    const fallback = screen.getByRole('button', { name: 'Show the token version' })
    expect(fallback).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(fallback)
    expect(screen.getByText(/--header "Authorization: Bearer <token>"/)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Hide the token version' }))
    expect(screen.getByText(/--header "Authorization: Bearer <token>"/)).not.toBeVisible()
  })

  it('has a sub-tab per client, with one-click installs that carry no token', () => {
    show('/mcp?tab=connect&client=cursor')
    const names = within(screen.getByRole('tablist', { name: 'Client' }))
      .getAllByRole('tab')
      .map((t) => t.textContent)
    expect(names).toEqual([
      'Claude Code',
      'Claude app',
      'Cursor',
      'VS Code',
      'Codex CLI',
      'Gemini CLI',
      'Windsurf',
      'Other clients',
      'CI',
    ])
    const cursor = screen.getByRole('link', { name: 'Add to Cursor' }).getAttribute('href') ?? ''
    expect(cursor.startsWith('cursor://anysphere.cursor-deeplink/mcp/install?name=secflash')).toBe(
      true,
    )
    expect(atob(decodeURIComponent(cursor.split('config=')[1]))).not.toContain('Authorization')
    open(/VS Code/)
    const vscode = screen.getByRole('link', { name: 'Add to VS Code' }).getAttribute('href') ?? ''
    expect(decodeURIComponent(vscode)).not.toContain('Authorization')
    open(/Claude app/)
    expect(screen.getByText(/Add custom connector/)).toBeInTheDocument()
  })

  it('shows the CI workflow with the token as a secret and run_scan set to Allow', () => {
    show('/mcp?tab=connect&client=ci')
    expect(screen.getByText(/set run_scan to Allow in its Permissions/)).toBeInTheDocument()
    const yaml = screen.getByText(/uses: worksitout\/secflash@main/).textContent ?? ''
    expect(yaml).toContain('SECFLASH_TOKEN: ${{ secrets.SECFLASH_TOKEN }}')
    expect(yaml).toContain(`secflash-url: ${window.location.origin}\n`)
    expect(yaml).not.toContain('sfm_')
    expect(screen.getByText(/needs a public address/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'docs' })).toHaveAttribute(
      'href',
      '/docs/mcp#run-from-ci',
    )
  })

  it('lets an admin save the defaults for new connections', () => {
    show('/mcp?tab=defaults')
    expect(screen.getByRole('button', { name: 'Save defaults' })).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Careful' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save defaults' }))
    expect(saveDefaults.mock.calls[0][0]).toEqual({ scope: 'careful' })
  })

  it('locks the defaults for a member', () => {
    isAdmin = false
    show('/mcp?tab=defaults')
    expect(screen.queryByRole('button', { name: 'Save defaults' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Careful' })).toBeDisabled()
    expect(screen.getByText('Admins only')).toBeInTheDocument()
  })

  it('shows what each preset does per tool on Defaults', () => {
    show('/mcp?tab=defaults')
    expect(screen.getByText('What the assistant can do')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'Read only, run_scan: Block' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'Careful, run_scan: Ask first' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'Full access, run_scan: Allow' })).toBeInTheDocument()
    expect(screen.getAllByText(/ZAP full scan/).length).toBeGreaterThan(0)
  })
})
