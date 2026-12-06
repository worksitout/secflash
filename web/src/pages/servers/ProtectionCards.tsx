// ProtectionCards (Protections, Harden your setup): the server's items from the protection
// registry, one line each: name, real status from the last Verify, and Verify (read-only). A click
// opens the details: what it does, the status detail and "How to turn on" with copyable commands.
// Items with alternative_to sit in their own group: one of them is enough. On the box SecFlash
// runs on, the updates and backup watch adds a line under three rows and its details to their
// dialogs (WatchParts). Each row has an id (protection-backups), so a link from Home lands on it.
// Uses: hooks-servers (useProtections, useVerifyProtections, useServerWatch), ProtectionSteps,
// WatchParts, Ago, SolidLabel, ui/card, ui/dialog, lib/useHashScroll. Links to the Protections page.
// Used by: ServerPage.
import { ChevronRight, Loader2, ShieldCheck } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import type { components } from '@/api/schema'
import { useProtections, useServerWatch, useVerifyProtections } from '@/api/hooks-servers'
import { Ago } from '@/components/Ago'
import { type LabelTone, SolidLabel } from '@/components/SolidLabel'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { useHashScroll } from '@/lib/useHashScroll'
import { errorText } from '@/lib/utils'
import { ProtectionSteps } from './ProtectionSteps'
import { type Watch, WatchDetails, WatchLine } from './WatchParts'

type Item = components['schemas']['ProtectionOut']
type Status = Item['status']

const STATUS: Record<Status, { label: string; tone: LabelTone }> = {
  on: { label: 'On', tone: 'ok' },
  off: { label: 'Off', tone: 'medium' },
  unknown: { label: 'Unknown', tone: 'neutral' },
  not_applicable: { label: 'Can’t check here', tone: 'neutral' },
  unavailable: { label: 'Not available yet', tone: 'neutral' },
  not_used: { label: 'Not in use', tone: 'neutral' },
}

function StatusLabel({ item }: { item: Item }) {
  const s = STATUS[item.status]
  return <SolidLabel tone={s.tone}>{s.label}</SolidLabel>
}

function VerifyButton({ item, serverId }: { item: Item; serverId: number }) {
  const verify = useVerifyProtections()
  const busy = item.verifying || verify.isPending
  return (
    <Button
      variant="secondary"
      size="sm"
      disabled={busy}
      aria-label={`Verify ${item.name}`}
      onClick={() =>
        verify.mutate(
          { id: serverId, ids: [item.id] },
          { onError: (e) => toast.error(errorText(e)) },
        )
      }
    >
      {busy ? (
        <Loader2 className="size-4 animate-spin" aria-hidden />
      ) : (
        <ShieldCheck className="size-4" aria-hidden />
      )}
      {busy ? 'Verifying' : 'Verify'}
    </Button>
  )
}

function Verified({ item }: { item: Item }) {
  return item.verified_at ? (
    <Ago iso={item.verified_at} prefix="Verified " className="text-xs text-muted" />
  ) : (
    <span className="text-xs text-muted">Never verified</span>
  )
}

/** Everything about one item: what it does, the status detail, the commands and Verify. */
function Details({
  item,
  serverId,
  watch,
  onClose,
}: {
  item: Item
  serverId: number
  watch: Watch | null | undefined
  onClose: () => void
}) {
  const showSteps = item.steps.length > 0 && (item.verifiable || item.kind === 'harden')
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl">
        <DialogTitle className="flex items-baseline gap-2">
          {item.name}
          {item.ram && <span className="text-xs font-normal text-muted">{item.ram}</span>}
        </DialogTitle>
        {item.what && <DialogDescription>{item.what}</DialogDescription>}
        <div className="mt-4 rounded-md border border-line px-3 py-2.5">
          <StatusLabel item={item} />
          {item.detail && <p className="mt-1 text-sm text-muted">{item.detail}</p>}
        </div>
        {showSteps && (
          <section className="mt-5">
            <h3 className="text-sm font-semibold">How to turn on</h3>
            <ProtectionSteps steps={item.steps} />
          </section>
        )}
        <WatchDetails item={item} serverId={serverId} watch={watch} />
        <div className="mt-6 flex items-center gap-3">
          {item.docs && (
            <Link to={item.docs} className="text-sm">
              How protections work
            </Link>
          )}
          {item.verifiable && (
            <div className="ml-auto flex items-center gap-3">
              <Verified item={item} />
              <VerifyButton item={item} serverId={serverId} />
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

function Row({
  item,
  serverId,
  number,
  watch,
}: {
  item: Item
  serverId: number
  number?: number
  watch: Watch | null | undefined
}) {
  const [open, setOpen] = useState(false)
  return (
    <div id={`protection-${item.id}`} className="scroll-mt-6 py-2.5 first:pt-0 last:pb-0">
      <div className="flex items-center gap-3">
        {number !== undefined && (
          <span className="grid size-6 shrink-0 place-items-center rounded-full border border-line font-mono text-xs text-muted">
            {number}
          </span>
        )}
        <button
          type="button"
          aria-label={`Open ${item.name}`}
          onClick={() => setOpen(true)}
          className="group flex min-w-0 flex-1 items-center gap-3 rounded-sm text-left"
        >
          <span className="min-w-0 truncate text-sm font-medium text-fg group-hover:underline">
            {item.name}
          </span>
          {item.ram && <span className="shrink-0 text-xs text-muted">{item.ram}</span>}
          <span className="ml-auto flex shrink-0 items-center gap-3">
            <StatusLabel item={item} />
            <ChevronRight className="size-4 text-muted" aria-hidden />
          </span>
        </button>
        {/* Always there, so every status lines up whether or not the item can be verified. */}
        <div className="flex w-56 shrink-0 items-center justify-end gap-3">
          {item.verifiable && (
            <>
              <Verified item={item} />
              <VerifyButton item={item} serverId={serverId} />
            </>
          )}
        </div>
      </div>
      {/* What the updates and backup watch last saw, under the rows it watches. */}
      <WatchLine id={item.id} watch={watch} className={number !== undefined ? 'pl-9' : ''} />
      {open && (
        <Details item={item} serverId={serverId} watch={watch} onClose={() => setOpen(false)} />
      )}
    </div>
  )
}

function VerifyAll({ serverId, items }: { serverId: number; items: Item[] }) {
  const verify = useVerifyProtections()
  const ids = items.filter((i) => i.verifiable).map((i) => i.id)
  if (!ids.length) return null
  const busy = verify.isPending || items.some((i) => i.verifying)
  return (
    <Button
      variant="secondary"
      size="sm"
      disabled={busy}
      onClick={() =>
        verify.mutate({ id: serverId, ids }, { onError: (e) => toast.error(errorText(e)) })
      }
    >
      <ShieldCheck className="size-4" aria-hidden /> Verify all
    </Button>
  )
}

function Section({
  title,
  intro,
  items,
  serverId,
  numbered,
  watch,
}: {
  title: string
  intro: ReactNode
  items: Item[]
  serverId: number
  numbered?: boolean
  watch: Watch | null | undefined
}) {
  const steps = items.filter((i) => !i.alternative_to)
  const alternatives = items.filter((i) => i.alternative_to)
  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <VerifyAll serverId={serverId} items={items} />
      </CardHeader>
      <CardBody>
        <p className="mb-3 text-sm text-muted">{intro}</p>
        <div className="divide-y divide-line">
          {steps.map((item, i) => (
            <Row
              key={item.id}
              item={item}
              serverId={serverId}
              number={numbered ? i + 1 : undefined}
              watch={watch}
            />
          ))}
        </div>
        {alternatives.length > 0 && (
          <div className="mt-4 border-t border-line pt-4">
            <p className="mb-3 text-sm font-medium text-fg">
              Alternatives to WireGuard: one tunnel is enough
            </p>
            <div className="divide-y divide-line">
              {alternatives.map((item) => (
                <Row key={item.id} item={item} serverId={serverId} watch={watch} />
              ))}
            </div>
          </div>
        )}
      </CardBody>
    </Card>
  )
}

export function ProtectionCards({ serverId, isLocal }: { serverId: number; isLocal: boolean }) {
  const q = useProtections(serverId)
  // Only the box SecFlash runs on has a watch: nothing of it can be read from outside.
  const watch = useServerWatch(serverId, isLocal).data
  useHashScroll(Boolean(q.data))
  if (!q.data) {
    return (
      <Card className="mb-4">
        <CardHeader>
          <CardTitle>Protections</CardTitle>
        </CardHeader>
        <CardBody>
          <p className="text-sm text-muted">
            {q.isError ? `Couldn’t load protections: ${errorText(q.error)}` : 'Loading…'}
          </p>
        </CardBody>
      </Card>
    )
  }
  const protections = q.data.filter((p) => p.kind === 'protection')
  const harden = q.data.filter((p) => p.kind === 'harden')
  const outside = harden.filter((p) => p.checks.includes('outside')).map((p) => p.name)
  return (
    <>
      <Section
        title="Protections"
        serverId={serverId}
        items={protections}
        watch={watch}
        intro={
          isLocal ? (
            <>
              You run the commands; Verify only reads.{' '}
              <Link to="/docs/protections#server-page">How protections work</Link>
              {' · '}
              <Link to="/protections">All protections</Link>
            </>
          ) : (
            <>
              These are part of SecFlash’s own stack, so they only exist on the box SecFlash runs
              on. <Link to="/protections">All protections</Link>
            </>
          )
        }
      />
      <Section
        title="Harden your setup"
        serverId={serverId}
        items={harden}
        numbered
        watch={watch}
        intro={
          isLocal
            ? 'These run on the host. Verify reads the settings through host-audit and, where it can, looks from the internet.'
            : `From outside, SecFlash can check: ${outside.join(', ')}. The rest can only be checked on the box SecFlash runs on.`
        }
      />
    </>
  )
}
