// WaitingBanner: "1 call waits for your OK", the line shown while an assistant's call to a tool set
// to Ask first waits for an admin. On Settings → MCP its Review button opens Approvals; on Home
// (McpWaitingOnHome) it links there, so a waiting call is seen without MCP in the main sidebar.
// Uses: hooks (useIsAdmin via AdminOnly), hooks-mcp (useMcpApprovals), ui/button, react-router,
// lib/utils, lucide-react. Used by: McpPage, HomePage.
import { Hand } from 'lucide-react'
import { Link } from 'react-router'
import { useMcpApprovals } from '@/api/hooks-mcp'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

export const MCP_APPROVALS = '/settings/mcp?tab=approvals'

function waitText(count: number): string {
  return `${count === 1 ? '1 call waits' : `${count} calls wait`} for your OK: a tool set to Ask first.`
}

export function WaitingBanner({
  count,
  onOpen,
  className = 'mb-6',
}: {
  count: number
  onOpen?: () => void
  className?: string
}) {
  return (
    <div
      role="status"
      className={cn(
        'flex items-center gap-3 rounded-lg border border-line bg-raised px-4 py-3',
        className,
      )}
    >
      <Hand className="size-4 shrink-0 text-fg" aria-hidden />
      <p className="flex-1 text-sm text-fg">{waitText(count)}</p>
      {onOpen ? (
        <Button size="sm" variant="secondary" onClick={onOpen}>
          Review
        </Button>
      ) : (
        <Button size="sm" variant="secondary" asChild>
          <Link to={MCP_APPROVALS}>Review</Link>
        </Button>
      )}
    </div>
  )
}

/** Home's copy of the line: admins only, nothing while no call waits. */
export function McpWaitingOnHome() {
  const admin = useIsAdmin()
  const approvals = useMcpApprovals(admin)
  const count = admin ? (approvals.data?.pending.length ?? 0) : 0
  return count > 0 ? <WaitingBanner count={count} className="" /> : null
}
