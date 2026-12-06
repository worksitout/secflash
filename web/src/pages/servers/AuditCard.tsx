// AuditCard: the server's newest audit on its page. Shows "not audited yet", a running state
// (polled), a failure message, or the findings worst-first as one-line rows that open the issue
// panel, each with Mark as expected, and what's been marked folded below. For the local server it also shows the
// inside checks: the Lynis hardening score and AIDE's file watch, or a note linking the setup guide
// when they're off, and why the outside checks were skipped when the server's own address isn't
// public. Also the Run audit button for the header.
// Uses: Ago, hooks-servers, ResultRow, EmptyState (StateNote), ui/card, ui/button, lucide.
// Used by: ServerPage.
import { Play } from 'lucide-react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useLatestAudit, useStartAudit } from '@/api/hooks-servers'
import { ExpectedResults, ResultRow, resultKey } from '@/components/ResultRow'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { errorText } from '@/lib/utils'
import type { AuditData } from './auditData'

const live = (status?: string) => status === 'queued' || status === 'running'

function fileWatch(d: AuditData): string {
  if (d.aide_error) return `File watch could not run: ${d.aide_error}`
  if (d.aide_baseline)
    return 'File watch: first fingerprint recorded. The next audit lists changes.'
  const c = d.aide_changes
  if (!c) return ''
  const total = c.added + c.removed + c.changed
  return total
    ? `File watch: ${total} changed since the last audit.`
    : 'File watch: no changes since the last audit.'
}

function InsideSummary({ data }: { data: AuditData }) {
  if (!data.inside) {
    return (
      <p className="mb-3 text-sm text-muted">
        Inside checks are off{data.inside_error ? ` (${data.inside_error})` : ''}.{' '}
        <Link to="/docs/server-inside-checks">How to turn them on</Link>
      </p>
    )
  }
  return (
    <div className="mb-3 flex items-baseline gap-6">
      {typeof data.hardening_index === 'number' ? (
        <div>
          <span className="font-heading text-2xl font-extrabold text-fg">
            {data.hardening_index}
          </span>
          <span className="text-sm text-muted"> / 100 hardening score</span>
        </div>
      ) : (
        <span className="text-sm text-muted">Hardening score unavailable: {data.lynis_error}</span>
      )}
      <span className="text-sm text-muted">{fileWatch(data)}</span>
      <Link to="/docs/server-first-audit" className="ml-auto text-sm">
        Reading the score
      </Link>
    </div>
  )
}

export function RunAuditButton({ serverId }: { serverId: number }) {
  const latest = useLatestAudit(serverId)
  const start = useStartAudit()
  const busy = start.isPending || live(latest.data?.status)
  return (
    <Button
      disabled={busy}
      onClick={() =>
        start.mutate(serverId, {
          onSuccess: () => toast.success('Audit started'),
          onError: (e) => toast.error(errorText(e)),
        })
      }
    >
      <Play aria-hidden /> {busy ? 'Auditing…' : 'Run audit'}
    </Button>
  )
}

export function AuditCard({ serverId, isLocal = false }: { serverId: number; isLocal?: boolean }) {
  const latest = useLatestAudit(serverId)
  const audit = latest.data
  const done = audit?.status === 'done'
  const data = (audit?.data ?? {}) as AuditData
  const scope = `server:${serverId}`
  const expected = audit?.expected ?? []
  // Only the local box can have its outside part skipped (its address isn't public).
  const outsideRan = data.outside !== false
  const insideRan = isLocal && data.inside === true
  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle>Hardening audit</CardTitle>
      </CardHeader>
      <CardBody>
        {isLocal && done && <InsideSummary data={data} />}
        {done && !outsideRan && (
          <p className="mb-3 text-sm text-muted">{data.outside_skipped}</p>
        )}
        {!audit ? (
          <p className="text-sm text-muted">
            Not audited yet. Run audit checks the server from the outside: about 1,100 common ports,
            SSH login and its host key, IPv6, and a site answering on the bare IP.
            {isLocal &&
              ' On this server it also scores its hardening, watches system files and lists its containers, unpatched packages and accounts.'}
          </p>
        ) : live(audit.status) ? (
          <p className="text-sm text-muted">
            {isLocal
              ? 'Auditing outside and inside. The inside checks take a few minutes.'
              : 'Auditing from the outside. This takes about a minute.'}
          </p>
        ) : audit.status === 'failed' ? (
          <StateNote tone="error">The audit could not run: {audit.error}</StateNote>
        ) : audit.findings.length === 0 ? (
          expected.length > 0 ? (
            <StateNote tone="good">
              Nothing else found (<Ago iso={audit.finished_at} />).
            </StateNote>
          ) : outsideRan ? (
            <StateNote tone="good">
              Nothing found (<Ago iso={audit.finished_at} />). No risky ports are open and SSH takes keys
              only.
            </StateNote>
          ) : insideRan ? (
            <StateNote tone="good">
              The inside checks found nothing (<Ago iso={audit.finished_at} />).
            </StateNote>
          ) : null
        ) : (
          <div className="-mx-5 divide-y divide-line">
            <p className="px-5 pb-3 text-xs text-muted">Audited <Ago iso={audit.finished_at} /></p>
            {audit.findings.map((f) => (
              <ResultRow key={resultKey(f)} scope={scope} item={f} />
            ))}
          </div>
        )}
        {done && <ExpectedResults scope={scope} items={expected} />}
      </CardBody>
    </Card>
  )
}
