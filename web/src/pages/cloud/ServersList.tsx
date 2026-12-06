// ServersList: the Cloud page's Servers part, one entry in its second sidebar however many servers
// there are. A short summary row per server from its newest audit: protections on and off,
// packages to update, whether it needs a reboot, how many things to fix and when it was audited.
// Each row links to the server's page, which has the audit itself; nothing of it is repeated here.
// What an audit couldn't see (inside a server it only looked at from outside) is a dash, never a
// guess. With no server it is one line.
// Uses: hooks-cloud (types), Ago, CloudGroup (CloudGroup, StateMark), SeverityBadge (SeverityDot),
// ui/card, lucide-react, react-router, lib/utils. Used by: CloudSections.
import { ChevronRight, Server } from 'lucide-react'
import { Link } from 'react-router'
import type { CloudOverview, GroupState, ServerSummary } from '@/api/hooks-cloud'
import { Ago } from '@/components/Ago'
import { SeverityDot } from '@/components/SeverityBadge'
import { Card } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import { CloudGroup, StateMark } from './CloudGroup'

const COLS =
  'grid grid-cols-[minmax(0,1fr)_7.5rem_7.5rem_6.5rem_7.5rem_7rem_1rem] items-center gap-4 px-5'
const HEAD = 'text-meta font-medium tracking-wide text-muted uppercase'
const UNKNOWN = <span className="text-muted">–</span>

function protections(s: ServerSummary) {
  if (!s.protections_on && !s.protections_off)
    return <span className="text-muted">Not verified</span>
  return (
    <>
      {s.protections_on} on
      {s.protections_off > 0 && <span className="text-muted"> · {s.protections_off} off</span>}
    </>
  )
}

function packages(n: number | null | undefined) {
  if (n == null) return UNKNOWN
  return n ? (
    `${n.toLocaleString('en-US')} to update`
  ) : (
    <span className="text-muted">Up to date</span>
  )
}

function reboot(needed: boolean | null | undefined) {
  if (needed == null) return UNKNOWN
  if (!needed) return <span className="text-muted">Not needed</span>
  return (
    <span className="inline-flex items-center gap-1.5">
      <SeverityDot severity="medium" />
      Needed
    </span>
  )
}

const stateOf = (s: ServerSummary): GroupState =>
  s.to_fix > 0 ? 'issues' : s.audited_at && s.status !== 'failed' ? 'clear' : 'not_checked'

function ServerLine({ server }: { server: ServerSummary }) {
  return (
    <li>
      <Link
        to={`/servers/${server.id}`}
        className={cn(COLS, 'min-h-16 py-3 text-body text-fg no-underline hover:bg-hover')}
      >
        <span className="flex min-w-0 items-center gap-3">
          <Server className="size-5 shrink-0 text-muted" aria-hidden />
          <span className="min-w-0">
            <span className="block truncate font-medium">{server.name}</span>
            <span className="block truncate font-mono text-meta text-muted">{server.host}</span>
          </span>
        </span>
        <span>{protections(server)}</span>
        <span>{packages(server.packages_to_update)}</span>
        <span>{reboot(server.reboot_needed)}</span>
        <StateMark state={stateOf(server)} toFix={server.to_fix} />
        <span className="text-meta text-muted">
          {server.audited_at ? <Ago iso={server.audited_at} /> : 'Not audited yet'}
        </span>
        <ChevronRight className="size-4 text-muted" aria-hidden />
      </Link>
    </li>
  )
}

export function ServersList({ group }: { group: CloudOverview['servers'] }) {
  return (
    <CloudGroup id="part-servers" title="Servers" head={group} readWord="Audited">
      <Card className="overflow-hidden">
        <div aria-hidden className={cn(COLS, HEAD, 'min-h-9 border-b border-line')}>
          <span>Server</span>
          <span>Protections</span>
          <span>Packages</span>
          <span>Reboot</span>
          <span>Issues</span>
          <span>Audited</span>
          <span />
        </div>
        <ul className="divide-y divide-line">
          {group.servers.map((server) => (
            <ServerLine key={server.id} server={server} />
          ))}
        </ul>
      </Card>
    </CloudGroup>
  )
}
