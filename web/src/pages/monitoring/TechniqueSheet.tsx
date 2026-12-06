// TechniqueSheet: the side panel for one ATT&CK technique on the Coverage page (a Radix Dialog, like
// components/codes/CodeSheet): its ID and state, one plain sentence on what it is, what we watch,
// using what and how often, what we can't see of it, the real detections of the last 30 days that
// landed on it (each a link to the Detections page), and a link to attack.mitre.org. A planned
// check says it isn't built, in plain words. A technique we can't see has no ID in our data, so its
// link goes to the tactic's page instead.
// Uses: radix-ui, react-router, lucide-react, Ago, ui/dialog (DialogCloseButton), hooks-detections
// (the Detection type), lib/attackCoverage, lib/attackPlain, lib/detections, TechniqueCell (Picked).
// Used by: CoveragePage.
import { ExternalLink } from 'lucide-react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import type { ReactNode, RefObject } from 'react'
import { Link } from 'react-router'
import type { Detection } from '@/api/hooks-detections'
import { Ago } from '@/components/Ago'
import { DialogCloseButton } from '@/components/ui/dialog'
import { COVERAGE, STATE_LABEL, attackUrl, cellState, tacticUrl } from '@/lib/attackCoverage'
import { PLAIN, TACTIC_UNSEEN } from '@/lib/attackPlain'
import { detectionLink } from '@/lib/detections'
import type { Picked } from './TechniqueCell'

function Well({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="rounded-md border border-line bg-well px-3 py-2.5 text-sm">
      <div className="mb-0.5 text-xs font-medium text-muted">{label}</div>
      {children}
    </div>
  )
}

function Landed({ detections }: { detections: Detection[] }) {
  return (
    <section aria-label="Detections in the last 30 days" className="pt-2">
      <h3 className="text-xs font-medium text-muted">
        Detections in the last 30 days{detections.length > 0 && `: ${detections.length}`}
      </h3>
      {detections.length === 0 ? (
        <p className="mt-1 text-sm">None.</p>
      ) : (
        <ul className="mt-1 divide-y divide-line text-sm">
          {detections.map((d) => (
            <li key={d.id} className="flex items-baseline gap-3 py-2">
              <Link to={detectionLink(d)} className="min-w-0 flex-1 wrap-break-word">
                {d.title}
              </Link>
              <span className="shrink-0 text-xs text-muted">
                {d.server_name} · <Ago iso={d.at} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

function Details({ picked, detections }: { picked: Picked; detections: Detection[] }) {
  const e = COVERAGE[picked.name]
  if (!e) {
    return (
      <Well label="Why we can't see it">
        {TACTIC_UNSEEN[picked.tactic.id] ??
          'Nothing SecFlash reads on a small Linux box shows this.'}
      </Well>
    )
  }
  if (!e.live) {
    return (
      <>
        <p className="text-sm text-muted">Planned: this check isn't built yet.</p>
        <Well label="What we'll watch">{e.signal}</Well>
        <Well label="Will use">{e.source}</Well>
        <Well label="How often, once built">{e.every}</Well>
      </>
    )
  }
  const plain = PLAIN[picked.name]
  return (
    <>
      {plain && <p className="text-sm">{plain.what}</p>}
      <Well label="What we watch">{e.signal}</Well>
      <Well label="Using">{e.source}</Well>
      <Well label="How often">{e.every}</Well>
      {plain && <Well label="What we can't see">{plain.cantSee}</Well>}
      <Landed detections={detections} />
    </>
  )
}

export function TechniqueSheet({
  picked,
  hits,
  landed,
  returnFocus,
  onClose,
}: {
  picked: Picked | null
  hits: ReadonlySet<string>
  /** The detections that landed on each hit technique, by name, newest first. */
  landed: Record<string, Detection[]>
  /** The cell that opened it: focus goes back there on close (there is no Radix Trigger). */
  returnFocus: RefObject<HTMLElement | null>
  onClose: () => void
}) {
  const entry = picked ? COVERAGE[picked.name] : undefined
  return (
    <DialogPrimitive.Root open={picked !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="sf-dialog-overlay fixed inset-0 z-50 bg-overlay" />
        <DialogPrimitive.Content
          className="sf-dialog-overlay fixed inset-y-0 right-0 z-50 flex w-full max-w-md flex-col border-l border-line bg-card shadow-xl"
          aria-describedby={undefined}
          onCloseAutoFocus={(e) => {
            if (!returnFocus.current) return
            e.preventDefault()
            returnFocus.current.focus()
          }}
        >
          {picked && (
            <>
              <header className="flex items-start gap-3 border-b border-line px-6 py-4">
                <div className="min-w-0 flex-1">
                  <code className="font-mono text-[0.8125rem] font-medium text-muted">
                    {entry?.id ?? 'Not watched'}
                  </code>
                  <DialogPrimitive.Title className="mt-1 font-heading text-lg font-extrabold">
                    {picked.name}
                  </DialogPrimitive.Title>
                  <div className="text-xs text-muted">
                    {picked.tactic.name} · {STATE_LABEL[cellState(picked.name, hits)]}
                  </div>
                </div>
                <DialogCloseButton />
              </header>
              <div className="flex-1 space-y-3 overflow-y-auto px-6 py-5">
                <Details picked={picked} detections={landed[picked.name] ?? []} />
              </div>
              <footer className="flex justify-end border-t border-line px-6 py-3">
                <a
                  href={entry ? attackUrl(entry.id) : tacticUrl(picked.tactic.id)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex h-8 items-center gap-2 rounded-md border border-line bg-raised px-3 text-xs font-medium text-fg no-underline hover:border-muted hover:bg-hover"
                >
                  <ExternalLink className="size-4" aria-hidden />
                  {entry ? 'View on attack.mitre.org' : 'View the tactic on attack.mitre.org'}
                </a>
              </footer>
            </>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
