// ServersPage (/servers): the boxes SecFlash audits (v3 Group 3), separate from apps. The box
// SecFlash runs on is always first; more can be added. Each row links to the server's page.
// The hosted version never lists that box and says so.
// Uses: Ago, hooks-servers, hooks-install (useHosted), AddServerDialog, EmptyState (StateNote),
// PageHeader, Card, react-router, lucide.
// Used by: src/App.tsx routes.
import { ChevronRight, Server } from 'lucide-react'
import { Link } from 'react-router'
import { useServers } from '@/api/hooks-servers'
import { useHosted } from '@/api/hooks-install'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { PageHeader } from '@/components/PageHeader'
import { CardSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { errorText } from '@/lib/utils'
import { AddServerDialog } from './AddServerDialog'

export function ServersPage() {
  const servers = useServers()
  const hosted = useHosted()
  return (
    <div>
      <PageHeader title="Servers" actions={<AddServerDialog />} />
      {hosted && (
        <StateNote tone="neutral" className="mb-4">
          Checks of the box SecFlash runs on are not part of the hosted version.
        </StateNote>
      )}
      {servers.isLoading ? (
        <CardSkeleton lines={3} />
      ) : !servers.data ? (
        <p className="text-sm text-muted">{errorText(servers.error, 'Could not load servers')}</p>
      ) : (
        <Card className="divide-y divide-line">
          {servers.data.map((s) => (
            <Link
              key={s.id}
              to={`/servers/${s.id}`}
              className="flex items-center gap-3 p-4 no-underline transition-colors hover:bg-hover"
            >
              <Server className="size-5 shrink-0 text-muted" aria-hidden />
              <div className="min-w-0 flex-1">
                <div className="font-medium text-fg">{s.name}</div>
                <div className="truncate font-mono text-xs text-muted">
                  {s.host}
                  {s.is_local && <span className="font-sans"> · the box SecFlash runs on</span>}
                </div>
              </div>
              <span className="shrink-0 text-sm text-muted">
                {s.last_audit_at ? (
                  <Ago iso={s.last_audit_at} prefix="Audited " />
                ) : (
                  'Not audited yet'
                )}
              </span>
              <ChevronRight className="size-4 shrink-0 text-muted" aria-hidden />
            </Link>
          ))}
        </Card>
      )}
    </div>
  )
}
