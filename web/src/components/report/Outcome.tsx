// How a check ended when it didn't finish cleanly, each kind with its own icon, words and action:
// blocked by the host's firewall (docs link; "Couldn't check" with a link to the app's request
// header when the firewall's page was all the check got), partial (how far it got), crashed or out of memory
// (Run again), needs setup (link to the setting, or to the Google Cloud page that turns an API on),
// not applicable, or failed. OutcomeNotice sits in the subgroup it belongs to (whose head then needs
// no pill); OutcomePill marks a tab, as a solid label in the kind's colour.
// Uses: lucide-react, react-router, hooks.useStartScan, ui/button, SolidLabel, src/api/report.
// Used by: report/GroupPanel, report/Subgroup, report/ReportBottom, report/CompactReport,
// pages/render/CustomerReport (OutcomeIcon).
import {
  ArrowUpRight,
  CircleCheck,
  CircleSlash,
  CircleX,
  Hourglass,
  MemoryStick,
  RotateCcw,
  Settings2,
  ShieldAlert,
  type LucideIcon,
} from 'lucide-react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useStartScan } from '@/api/hooks'
import type { Outcome, OutcomeKind } from '@/api/report'
import { type LabelTone, SolidLabel } from '@/components/SolidLabel'
import { Button } from '@/components/ui/button'
import { cn, errorText } from '@/lib/utils'

const ICON: Record<OutcomeKind, LucideIcon> = {
  done: CircleCheck,
  blocked: ShieldAlert,
  partial: Hourglass,
  crashed: CircleX,
  setup: Settings2,
  not_applicable: CircleSlash,
  failed: CircleX,
}
const TONE: Record<OutcomeKind, string> = {
  done: 'text-ok',
  blocked: 'text-medium',
  partial: 'text-medium',
  crashed: 'text-critical',
  setup: 'text-info',
  not_applicable: 'text-muted',
  failed: 'text-critical',
}
/** What the subgroup says above the reason, per kind. */
const LEAD: Record<OutcomeKind, string> = {
  done: '',
  blocked: 'Blocked by the host’s firewall.',
  partial: 'Only partly checked.',
  crashed: 'This check couldn’t run: it crashed.',
  setup: 'Not checked yet: something needs setting up.',
  not_applicable: 'Doesn’t apply to this app.',
  failed: 'This check couldn’t run.',
}

const OOM = 'Ran out of memory'
/** The site's firewall answered instead of the site: the check saw nothing (its note says who). */
const COULDNT_CHECK = "Couldn't check"

function lead(outcome: Outcome): string {
  if (outcome.label === OOM) return 'This check ran out of memory.'
  if (outcome.label === COULDNT_CHECK) return 'Couldn’t check.'
  return LEAD[outcome.kind]
}

/** The outcome's icon in its colour (a memory chip when the check ran out of memory). */
export function OutcomeIcon({ outcome, className }: { outcome: Outcome; className?: string }) {
  const cls = cn(className, TONE[outcome.kind])
  if (outcome.label === OOM) return <MemoryStick className={cls} aria-hidden />
  const Icon = ICON[outcome.kind]
  return <Icon className={cls} aria-hidden />
}

/** The label's colour per kind: the same colours as TONE. */
const LABEL_TONE: Record<OutcomeKind, LabelTone> = {
  done: 'ok',
  blocked: 'medium',
  partial: 'medium',
  crashed: 'critical',
  setup: 'info',
  not_applicable: 'neutral',
  failed: 'critical',
}

export function OutcomePill({ outcome, className }: { outcome: Outcome; className?: string }) {
  return (
    <SolidLabel tone={LABEL_TONE[outcome.kind]} className={className}>
      {outcome.label}
    </SolidLabel>
  )
}

export function OutcomeAction({ outcome, appId }: { outcome: Outcome; appId: number }) {
  const start = useStartScan()
  const a = outcome.action
  if (!a) return null
  if (a.rerun) {
    const kind = a.rerun
    return (
      <Button
        size="sm"
        variant="secondary"
        data-no-print
        disabled={start.isPending}
        onClick={() =>
          start.mutate(
            { appId, kinds: [kind] },
            {
              onSuccess: () => toast('Started again. A new report appears when it finishes.'),
              onError: (e) => toast.error(errorText(e)),
            },
          )
        }
      >
        <RotateCcw /> {a.label}
      </Button>
    )
  }
  if (a.href)
    return (
      <Button size="sm" variant="secondary" asChild data-no-print>
        <a href={a.href} target="_blank" rel="noreferrer">
          {a.label} <ArrowUpRight />
        </a>
      </Button>
    )
  return (
    <Button size="sm" variant="secondary" asChild data-no-print>
      <Link to={a.to ?? '/'}>{a.label}</Link>
    </Button>
  )
}

export function OutcomeNotice({ outcome, appId }: { outcome: Outcome; appId: number }) {
  return (
    <div role="note" className="flex items-start gap-3 px-4 py-3 text-[0.8438rem]">
      <OutcomeIcon outcome={outcome} className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 flex-1">
        <b className="font-semibold">{lead(outcome)}</b>{' '}
        {outcome.progress && <span>{outcome.progress}. </span>}
        <span className="text-muted">{outcome.note}</span>
      </div>
      <OutcomeAction outcome={outcome} appId={appId} />
    </div>
  )
}
