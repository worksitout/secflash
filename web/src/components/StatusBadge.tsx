// StatusBadge: the word for an app status (active, pending, paused, archived) or a scan status, as
// a solid label: good states (active, done) green, waiting or working ones blue, failed red, the
// rest neutral.
// Uses: SolidLabel. Used by: AppCard, AppAccordion, Scans lists, App Overview.
import { type LabelTone, SolidLabel } from '@/components/SolidLabel'

const LOOK: Record<string, { label: string; tone: LabelTone }> = {
  active: { label: 'Active', tone: 'ok' },
  pending: { label: 'Pending', tone: 'info' },
  paused: { label: 'Paused', tone: 'neutral' },
  archived: { label: 'Archived', tone: 'neutral' },
  queued: { label: 'Queued', tone: 'neutral' },
  running: { label: 'Running', tone: 'info' },
  done: { label: 'Done', tone: 'ok' },
  failed: { label: 'Failed', tone: 'critical' },
  cancelling: { label: 'Cancelling', tone: 'info' },
  cancelled: { label: 'Cancelled', tone: 'neutral' },
}

export function StatusBadge({ status, className }: { status: string; className?: string }) {
  const look = LOOK[status] ?? { label: status, tone: 'neutral' }
  return (
    <SolidLabel tone={look.tone} className={className}>
      {look.label}
    </SolidLabel>
  )
}
