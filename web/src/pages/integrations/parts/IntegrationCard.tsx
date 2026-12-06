// One card in the Integrations grid: logo (or an empty logo space), name, a one-line tagline and
// the status badge (Connected in the ok tint, Not connected neutral).
// The whole card is a button that opens the card's detail. ConnectionStatus is the same badge,
// also shown in the detail's Connect column. A member's cards have no badge (only admins see it).
// Uses: Logo, lib/integrationTypes, lib/utils. Used by: Directory, IntegrationDetail.
import { Logo } from '@/components/Logo'
import type { Integration } from '@/lib/integrationTypes'
import { cn } from '@/lib/utils'

export type Status = 'connected' | 'none'

const LABEL: Record<Status, string> = {
  connected: 'Connected',
  none: 'Not connected',
}

export function ConnectionStatus({ status }: { status: Status }) {
  return (
    <span
      className={cn(
        'inline-flex w-fit items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap',
        status === 'connected' ? 'border-ok-line bg-ok-surface' : 'border-line bg-raised',
      )}
    >
      <span
        aria-hidden
        className={cn('size-2 rounded-full', status === 'connected' ? 'bg-ok' : 'bg-muted')}
      />
      {LABEL[status]}
    </span>
  )
}

export function IntegrationCard({
  it,
  status,
  onOpen,
}: {
  it: Integration
  /** null: a member, who doesn't see what is set up. */
  status: Status | null
  onOpen: () => void
}) {
  return (
    <li className="list-none">
      <button
        type="button"
        onClick={onOpen}
        data-card={it.id}
        className="flex h-full w-full cursor-pointer flex-col gap-3 rounded-lg border border-line p-4 text-left hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
      >
        <span className="flex min-w-0 items-center gap-3">
          <Logo icon={it.logo} size="lg" />
          <span className="min-w-0 font-heading leading-snug font-extrabold">{it.name}</span>
        </span>
        <span className="text-sm text-muted">{it.tagline}</span>
        {status && (
          <span className="mt-auto">
            <ConnectionStatus status={status} />
          </span>
        )}
      </button>
    </li>
  )
}
