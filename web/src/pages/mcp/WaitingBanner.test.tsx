// Tests for the waiting line: Home shows it to an admin while an Ask-first call waits, with Review
// linking to Settings, MCP, Approvals; nothing at zero, and nothing for a member.
// Uses: vitest, @testing-library/react, react-router, WaitingBanner. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { McpWaitingOnHome } from './WaitingBanner'

let pending: unknown[] = []
let admin = true
vi.mock('@/api/hooks-mcp', () => ({ useMcpApprovals: () => ({ data: { pending } }) }))
vi.mock('@/components/AdminOnly', () => ({ useIsAdmin: () => admin }))

function show() {
  return render(
    <MemoryRouter>
      <McpWaitingOnHome />
    </MemoryRouter>,
  )
}

describe('waiting line on Home', () => {
  it('links an admin to the waiting calls', () => {
    pending = [{ id: 1 }, { id: 2 }]
    admin = true
    show()
    expect(screen.getByRole('status')).toHaveTextContent('2 calls wait for your OK')
    expect(screen.getByRole('link', { name: 'Review' })).toHaveAttribute(
      'href',
      '/settings/mcp?tab=approvals',
    )
  })

  it('says nothing while no call waits, or to a member', () => {
    pending = []
    admin = true
    const { container, unmount } = show()
    expect(container).toBeEmptyDOMElement()
    unmount()
    pending = [{ id: 1 }]
    admin = false
    expect(show().container).toBeEmptyDOMElement()
  })
})
