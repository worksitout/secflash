// DataMapDialog: the pop-up behind a box of the visitor data map. It lists every kind of data that
// passes through the box: what, from where or to whom, how we know (Proven or Seen), in which
// consent phase, and one line of explanation. What needs a look is marked, and its open issues
// follow as the usual issue rows (they open the issue panel).
// Uses: api/hooks (useIssues), api/hooks-inventory (type), IssueRow, ui/dialog, lib/dataMap,
// Logo. Used by: DataMapView.
import { useIssues } from '@/api/hooks'
import type { DataMap, DataMapFlow } from '@/api/hooks-inventory'
import { IssueRow } from '@/components/IssueRow'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import {
  destinationDetail,
  flowNote,
  flowsThrough,
  kindLabel,
  otherEnds,
  PHASE_LABEL,
  PROOF_LABEL,
  senderDetail,
  senderName,
  SOURCES,
} from '@/lib/dataMap'
import { Logo } from '@/components/Logo'

interface Head {
  title: string
  detail: string
  logo?: { id: string; name: string }
}

function headOf(map: DataMap, boxId: string): Head {
  const [column, ...rest] = boxId.split(':')
  const id = rest.join(':')
  if (column === 'sender') {
    const s = map.senders.find((x) => x.id === id)
    if (!s) return { title: id, detail: 'Sent by' }
    return {
      title: senderName(s),
      detail: `Sent by · ${senderDetail(s)}`,
      logo: s.own ? undefined : { id: s.id, name: s.name },
    }
  }
  if (column === 'dest') {
    const d = map.destinations.find((x) => x.id === id)
    if (!d) return { title: id, detail: 'Goes to' }
    const parts = ['Goes to', destinationDetail(d), d.country ?? '']
    return {
      title: d.name,
      detail: parts.filter(Boolean).join(' · '),
      logo: { id: d.id, name: d.name },
    }
  }
  const source = SOURCES[id]
  return { title: source?.title ?? id, detail: `Comes from · ${source?.subtitle ?? ''}` }
}

function summary(flows: DataMapFlow[]): string {
  const look = flows.filter((f) => f.needs_look).length
  const kinds = `${flows.length} kind${flows.length === 1 ? '' : 's'} of data`
  return look
    ? `${kinds}, ${look} need${look === 1 ? 's' : ''} a look`
    : `${kinds}, nothing stands out`
}

export function DataMapDialog({
  appId,
  map,
  boxId,
  onClose,
}: {
  appId: number
  map: DataMap
  /** The open box ("sender:tool:gtm"), or null when the pop-up is shut. */
  boxId: string | null
  onClose: () => void
}) {
  const flows = boxId ? flowsThrough(map, boxId) : []
  const head = boxId ? headOf(map, boxId) : null
  const wanted = new Set(flows.flatMap((f) => f.issues.map((i) => i.id)))
  const issues = useIssues({ app_id: appId, check: ['privacy.'], limit: 200 })
  const open = (issues.data?.items ?? []).filter((i) => wanted.has(i.id))
  return (
    <Dialog open={boxId !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="flex max-h-[min(88vh,48rem)] max-w-2xl flex-col gap-0 p-0">
        {head && (
          <>
            <div className="flex items-center gap-3 border-b border-line p-6">
              {head.logo && <Logo id={head.logo.id} name={head.logo.name} size="lg" paper />}
              <div className="min-w-0">
                <DialogTitle className="truncate">{head.title}</DialogTitle>
                <DialogDescription className="mt-0.5">{head.detail}</DialogDescription>
              </div>
            </div>
            <div className="overflow-y-auto p-6 pt-4">
              <p className="text-sm text-muted">{summary(flows)}</p>
              <ul aria-label="Kinds of data" className="mt-2 divide-y divide-line">
                {flows.map((f) => {
                  const dest = map.destinations.find((d) => d.id === f.destination)
                  return (
                    <li
                      key={`${f.sender}|${f.destination}|${f.kind}|${f.hashed}`}
                      data-needs-look={f.needs_look || undefined}
                      className="py-3"
                    >
                      <div className="flex items-center justify-between gap-3">
                        <span className="inline-flex min-w-0 items-center gap-2 text-sm font-medium text-fg">
                          {f.needs_look && (
                            <span
                              role="img"
                              aria-label="Needs a look"
                              title="Needs a look"
                              className="inline-block size-2 shrink-0 rounded-full bg-medium"
                            />
                          )}
                          {kindLabel(f)}
                        </span>
                        <span className="shrink-0 rounded-full bg-chip px-2.5 py-0.5 text-xs font-medium text-muted">
                          {PROOF_LABEL[f.proof]}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-muted">
                        {boxId && otherEnds(map, f, boxId)} ·{' '}
                        {f.phases.map((p) => PHASE_LABEL[p].toLowerCase()).join(', ')}
                      </p>
                      {dest && <p className="mt-1 text-sm text-muted">{flowNote(f, dest)}</p>}
                    </li>
                  )
                })}
              </ul>
              {open.length > 0 && (
                <div className="mt-4">
                  <h3 className="text-xs font-medium text-muted">Open issues</h3>
                  <div className="mt-2 divide-y divide-line rounded-md border border-line">
                    {open.map((issue) => (
                      <IssueRow key={issue.id} issue={issue} showApp={false} />
                    ))}
                  </div>
                </div>
              )}
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
