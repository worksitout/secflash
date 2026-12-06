// Tests for the confirms before actions that can't be undone: revoking an MCP token and rejecting
// a pending app (it deletes the app). Nothing happens until the red button in the pop-up is
// pressed; Cancel does nothing. (Deleting a project is tested in ProjectSettingsPage.test.)
// Uses: vitest, @testing-library/react, react-router MemoryRouter, McpTab, AppCard (PendingActions).
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { PendingActions } from '@/components/AppCard'
import { McpTab } from './McpTab'

const revoke = vi.fn()
const deleteApp = vi.fn()

const token = {
  id: 7,
  name: 'Claude Code',
  prefix: 'sfm_abcd',
  scope: 'read',
  tools: [],
  danger: [],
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
}

vi.mock('@/api/hooks', () => ({
  useMe: () => ({ data: { id: 1, is_admin: true } }),
  useAppAction: () => ({ mutate: vi.fn(), isPending: false }),
  useDeleteApp: () => ({ mutate: deleteApp, isPending: false }),
}))
vi.mock('@/api/hooks-mcp', () => ({
  useMcpTokens: () => ({ data: [token], isLoading: false }),
  useMcpCatalogue: () => ({ data: undefined, isLoading: true }),
  useSetMcpAccess: () => ({ mutate: vi.fn(), isPending: false }),
  useRevokeMcpToken: () => ({ mutate: revoke, isPending: false }),
  useCreateMcpToken: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-trash', () => ({
  useMoveToTrash: () => ({ mutate: vi.fn(), isPending: false }),
  useRestoreFromTrash: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({
    data: [
      { id: 1, name: 'My apps', app_count: 2 },
      { id: 2, name: 'Old stuff', app_count: 0 },
    ],
  }),
  usePinProject: () => ({ mutate: vi.fn(), isPending: false }),
}))

beforeEach(() => vi.clearAllMocks())

describe('confirm before', () => {
  it('revoking a token', async () => {
    render(
      <MemoryRouter>
        <McpTab />
      </MemoryRouter>,
    )
    await userEvent.click(screen.getByRole('button', { name: /Revoke/ }))
    expect(revoke).not.toHaveBeenCalled()
    expect(screen.getByRole('dialog', { name: 'Revoke Claude Code?' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(revoke).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: /Revoke/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Revoke token' }))
    expect(revoke.mock.calls[0][0]).toBe(7)
  })

  it('rejecting a pending app', async () => {
    const app = { id: 3, name: 'Docs', url: 'https://docs.test', status: 'pending' }
    render(<PendingActions app={app as never} />)
    await userEvent.click(screen.getByRole('button', { name: /Reject/ }))
    expect(deleteApp).not.toHaveBeenCalled()
    expect(screen.getByRole('dialog', { name: 'Reject Docs?' })).toHaveTextContent('moves to Trash')
    await userEvent.click(screen.getByRole('button', { name: 'Reject app' }))
    expect(deleteApp.mock.calls[0][0]).toBe(3)
  })
})
