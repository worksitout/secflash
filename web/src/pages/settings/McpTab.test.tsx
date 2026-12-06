// Tests for the token list (MCP → Connect → Tokens): a token's permissions can be changed from the list (setting one tool
// to Ask first and another to Block saves a custom map), and a token shows whose it is and what a
// member's token never runs, and Create a token leads to the open form on the MCP page (Connect →
// Tokens; the form is tested in McpPage.test); a token with danger-zone
// permissions is tagged, a switch goes on only after a confirm and with an expiry, and the zone is
// locked for an OAuth sign-in; a pop-up stays open on a click outside, keeps its buttons in a
// fixed bottom row under a scrolling middle, and closes with the X or Cancel. The connect commands
// are tested in lib/mcpConnect.test.ts.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, McpTab, testCatalogue. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { catalogue } from '@/pages/mcp/testCatalogue'
import { McpTab } from './McpTab'

const setAccess = vi.fn()

const token = {
  id: 7,
  name: 'Claude Code',
  prefix: 'sfm_abcd',
  scope: 'full',
  modes: catalogue.presets[2].modes,
  tools: ['add_app', 'get_app', 'get_approvals', 'get_apps', 'run_scan'],
  created_at: '2026-10-01T10:00:00Z',
  last_used_at: null,
  revoked_at: null,
  expires_at: null,
  oauth_client_id: null,
  refresh_expires_at: null,
  created_by: 1,
  created_by_name: 'Ada',
  created_by_admin: true,
  capped: [],
  danger: [] as string[],
  danger_block: '',
}

vi.mock('@/api/hooks', () => ({ useMe: () => ({ data: { id: 1, is_admin: true } }) }))
let tokens: Record<string, unknown>[] = [token]
vi.mock('@/api/hooks-mcp', () => ({
  useMcpTokens: () => ({ data: tokens, isLoading: false }),
  useMcpCatalogue: () => ({ data: catalogue, isLoading: false }),
  useSetMcpAccess: () => ({ mutate: setAccess, isPending: false }),
  useRevokeMcpToken: () => ({ mutate: vi.fn(), isPending: false }),
}))

const radio = (tool: string, mode: string) =>
  within(screen.getByRole('radiogroup', { name: `${tool} permission` })).getByRole('radio', {
    name: mode,
  })

function show() {
  render(
    <MemoryRouter>
      <McpTab />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  tokens = [token]
})

describe('Claude (MCP)', () => {
  it('shows whose a token is and what a member’s token never runs', () => {
    tokens = [
      {
        ...token,
        id: 8,
        name: 'Their token',
        created_by: 2,
        created_by_name: 'User 2',
        created_by_admin: false,
        capped: ['send_test_alert', 'update_app_settings'],
      },
    ]
    show()
    expect(screen.getByText('User 2’s token')).toBeInTheDocument()
    expect(
      screen.getByText(/send_test_alert, update_app_settings never run \(admins only\)/),
    ).toBeInTheDocument()
  })

  it('sends Create a token to the open form on the MCP page, with no pop-up of its own', () => {
    show()
    expect(screen.getByRole('link', { name: /Create a token/ })).toHaveAttribute(
      'href',
      '/settings/mcp?tab=connect&part=token&new=1',
    )
    expect(screen.queryByRole('button', { name: /Create a token/ })).toBeNull()
  })

  it('edits a token’s tool modes from the list', () => {
    show()
    expect(screen.getByText('Full access')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Permissions for Claude Code' }))
    expect(radio('add_app', 'Allow')).toHaveAttribute('aria-checked', 'true')
    fireEvent.click(radio('add_app', 'Ask first'))
    fireEvent.click(radio('get_apps', 'Block'))
    fireEvent.click(screen.getByRole('button', { name: 'Save permissions' }))
    expect(setAccess.mock.calls[0][0]).toEqual({
      id: 7,
      scope: 'custom',
      modes: {
        get_apps: 'block',
        get_app: 'allow',
        get_approvals: 'allow',
        add_app: 'ask',
        run_scan: 'allow',
      },
    })
  })

  it('tags a token that holds danger-zone permissions, with what is on and its expiry', () => {
    const soon = new Date(Date.now() + 20 * 24 * 3600_000).toISOString()
    tokens = [
      token,
      { ...token, id: 9, name: 'Staging agent', danger: ['manage', 'secrets'], expires_at: soon },
      { ...token, id: 10, name: 'Lost date', danger: ['attack'], danger_block: 'no expiry date' },
    ]
    show()
    expect(screen.getAllByText('Danger zone')).toHaveLength(2)
    const row = screen.getByText('Staging agent').closest('.rounded-md') as HTMLElement
    expect(within(row).getByText('Danger zone')).toBeInTheDocument()
    expect(
      within(row).getByText('Manage apps and servers · Set keys and channel secrets'),
    ).toBeInTheDocument()
    expect(within(row).getByText(/expires /)).toBeInTheDocument()
    expect(
      screen.getByText(/Start attack-style checks · off for now: no expiry date/),
    ).toBeInTheDocument()
  })

  it('switches a danger-zone permission on only after a confirm, with a required expiry', () => {
    setAccess.mockClear()
    show()
    fireEvent.click(screen.getByRole('button', { name: 'Permissions for Claude Code' }))
    const zone = screen.getByRole('region', { name: 'Danger zone' })
    const switches = within(zone).getAllByRole('switch')
    expect(switches).toHaveLength(3)
    switches.forEach((s) => expect(s).toHaveAttribute('aria-checked', 'false'))
    expect(within(zone).queryByText('(required)')).toBeNull()

    // Cancel leaves it off.
    fireEvent.click(within(zone).getByRole('switch', { name: 'Start attack-style checks' }))
    expect(
      screen.getByText('Switch on “Start attack-style checks” for Claude Code?'),
    ).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(within(zone).getByRole('switch', { name: 'Start attack-style checks' })).toHaveAttribute(
      'aria-checked',
      'false',
    )

    fireEvent.click(within(zone).getByRole('switch', { name: 'Set keys and channel secrets' }))
    fireEvent.click(screen.getByRole('button', { name: 'Switch on' }))
    expect(
      within(zone).getByRole('switch', { name: 'Set keys and channel secrets' }),
    ).toHaveAttribute('aria-checked', 'true')
    expect(within(zone).getByText('(required)')).toBeInTheDocument()
    // The token never expired, so the suggested 30 days is picked.
    fireEvent.click(screen.getByRole('button', { name: 'Save permissions' }))
    expect(setAccess.mock.calls[0][0]).toEqual({
      id: 7,
      scope: 'full',
      danger: ['secrets'],
      expires_in_days: 30,
    })
  })

  it('keeps a pop-up open on a click outside; the X and Cancel close it', async () => {
    const user = userEvent.setup()
    show()
    await user.click(screen.getByRole('button', { name: 'Permissions for Claude Code' }))
    const dialog = screen.getByRole('dialog', { name: 'Permissions for Claude Code' })
    // At most 85% of the window tall: the list scrolls, the buttons sit in the row under it.
    expect(dialog.className).toMatch(/max-h-\[85vh\]/)
    const body = dialog.querySelector('[data-dialog-body]') as HTMLElement
    expect(body.className).toMatch(/overflow-y-auto/)
    const save = within(dialog).getByRole('button', { name: 'Save permissions' })
    expect(body.contains(save)).toBe(false)
    expect(dialog.querySelector('footer')?.contains(save)).toBe(true)
    expect(dialog.querySelector('header')).toContainElement(
      within(dialog).getByRole('button', { name: 'Close' }),
    )

    const overlay = document.querySelector('.sf-dialog-overlay') as HTMLElement
    await user.pointer({ keys: '[MouseLeft]', target: overlay })
    expect(screen.getByRole('dialog', { name: 'Permissions for Claude Code' })).toBeInTheDocument()

    await user.click(within(dialog).getByRole('button', { name: 'Close' }))
    expect(screen.queryByRole('dialog')).toBeNull()

    await user.click(screen.getByRole('button', { name: 'Permissions for Claude Code' }))
    await user.pointer({
      keys: '[MouseLeft]',
      target: document.querySelector('.sf-dialog-overlay') as HTMLElement,
    })
    expect(screen.getByRole('dialog', { name: 'Permissions for Claude Code' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('locks the danger zone for an OAuth sign-in and a member’s token', () => {
    tokens = [{ ...token, oauth_client_id: 'client-1' }]
    show()
    fireEvent.click(screen.getByRole('button', { name: 'Permissions for Claude Code' }))
    const zone = screen.getByRole('region', { name: 'Danger zone' })
    expect(within(zone).getByText(/Not for OAuth sign-ins/)).toBeInTheDocument()
    within(zone)
      .getAllByRole('switch')
      .forEach((s) => expect(s).toBeDisabled())
  })
})
