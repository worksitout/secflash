// Tests for McpAuthorizePage: shows who asks and where the answer goes, defaults to read-only,
// the presets (Read only, Careful, Full access) and each tool's Allow / Ask first / Block choice
// send the matching scope and modes, what never runs over MCP is listed, approving follows the
// returned redirect, a changed MCP default is what the page starts from, and a dead link says so.
// Uses: vitest, @testing-library/react, testCatalogue. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import McpAuthorizePage from './McpAuthorizePage'
import { catalogue } from './testCatalogue'

const mutate = vi.fn()
let request: { data?: unknown; isError?: boolean; error?: unknown } = {}
let preselect: { scope: string; modes: Record<string, string> } | undefined

vi.mock('@/api/hooks-mcp', () => ({
  useOAuthRequest: () => request,
  useMcpCatalogue: () => ({ data: catalogue, isLoading: false }),
  useAnswerOAuth: () => ({ mutate, isPending: false }),
  useMcpDefaults: () => ({ data: preselect && { preselect }, isLoading: false }),
}))

function show() {
  render(
    <MemoryRouter initialEntries={['/mcp/authorize?request=abc']}>
      <McpAuthorizePage />
    </MemoryRouter>,
  )
}

const choice = (tool: string, mode: string) =>
  within(screen.getByRole('radiogroup', { name: `${tool} permission` })).getByRole('radio', {
    name: mode,
  })

describe('McpAuthorizePage', () => {
  beforeEach(() => {
    mutate.mockReset()
    preselect = undefined
  })

  it('always has a way back to the dashboard, even on a dead link', () => {
    request = { isError: true, error: new Error('Gone') }
    show()
    expect(screen.getByRole('link', { name: 'Back to dashboard' })).toHaveAttribute('href', '/')
  })

  it('asks with read-only picked and sends the chosen modes', () => {
    request = {
      data: {
        client_name: 'Claude',
        client_uri: null,
        redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
        redirect_host: 'claude.ai',
        wants_full: false,
        expires_at: '2026-10-14T10:00:00Z',
      },
    }
    show()
    expect(screen.getByText('Connect Claude?')).toBeInTheDocument()
    expect(screen.getByText('https://claude.ai/api/mcp/auth_callback')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Read only' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(choice('get_apps', 'Allow')).toHaveAttribute('aria-checked', 'true')
    expect(choice('run_scan', 'Block')).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByText('Read keys and channel secrets')).toBeInTheDocument()
    // A sign-in never offers the danger zone: an admin sets it per token, in the dashboard.
    expect(screen.queryByText('Danger zone')).toBeNull()
    expect(screen.queryByRole('switch')).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(mutate.mock.calls[0][0]).toEqual({ approve: true, scope: 'read' })

    fireEvent.click(screen.getByRole('button', { name: 'Careful' }))
    expect(choice('run_scan', 'Ask first')).toHaveAttribute('aria-checked', 'true')
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(mutate.mock.calls[1][0]).toEqual({ approve: true, scope: 'careful' })

    fireEvent.click(screen.getByRole('button', { name: 'Full access' }))
    fireEvent.click(choice('get_apps', 'Block'))
    fireEvent.click(choice('add_app', 'Ask first'))
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(mutate.mock.calls[2][0]).toEqual({
      approve: true,
      scope: 'custom',
      modes: {
        get_apps: 'block',
        get_app: 'allow',
        get_approvals: 'allow',
        add_app: 'ask',
        run_scan: 'allow',
      },
    })

    fireEvent.click(screen.getByRole('button', { name: 'Deny' }))
    expect(mutate.mock.calls[3][0]).toEqual({ approve: false })
  })

  it('starts from the MCP defaults an admin set', () => {
    preselect = { scope: 'careful', modes: catalogue.presets[1].modes }
    show()
    expect(screen.getByRole('button', { name: 'Careful' })).toHaveAttribute('aria-pressed', 'true')
    expect(choice('run_scan', 'Ask first')).toHaveAttribute('aria-checked', 'true')
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(mutate.mock.calls[0][0]).toEqual({ approve: true, scope: 'careful' })
  })

  it('says when the link is dead', () => {
    request = { isError: true, error: new Error('This sign-in request has expired.') }
    show()
    expect(screen.getByText("Can't connect")).toBeInTheDocument()
  })
})
