// ThreatTags: the marks on a threat row, each one explaining itself on hover and keyboard focus:
// the severity, Exploited in the wild (on CISA's list; not proof this server was attacked), EPSS
// (the chance it gets used in the next 30 days), No fix yet and May affect you. A package row gives
// counts ("3 exploited in the wild"); an advisory row gives the plain mark.
// Uses: lucide-react, SeverityBadge, ui/tooltip, lib/utils, threatText. Used by: ThreatPackageRow,
// ThreatAdvisories, ThreatRow.
import { Flame } from 'lucide-react'
import type { ReactNode } from 'react'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Tooltip } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'
import { SEVERITY_TIP, TAG_TIP, threatBadge } from './threatText'

function Mark({ tip, strong, children }: { tip: string; strong?: boolean; children: ReactNode }) {
  return (
    <Tooltip content={tip}>
      <span
        tabIndex={0}
        className={cn(
          'inline-flex cursor-help items-center gap-1 rounded-full border border-line bg-raised px-2.5 py-0.5 text-xs font-medium whitespace-nowrap focus-visible:outline-2 focus-visible:outline-focus',
          strong ? 'text-critical-text' : 'text-muted',
        )}
      >
        {children}
      </span>
    </Tooltip>
  )
}

/** The severity badge, saying what the rating means when hovered or focused. */
export function SeverityTag({ severity, className }: { severity: string; className?: string }) {
  return (
    <Tooltip content={SEVERITY_TIP[severity] ?? SEVERITY_TIP.unknown}>
      <span
        tabIndex={0}
        className={cn(
          'inline-flex cursor-help rounded-full focus-visible:outline-2 focus-visible:outline-focus',
          className,
        )}
      >
        <SeverityBadge severity={threatBadge(severity)} />
      </span>
    </Tooltip>
  )
}

export function ThreatTags({
  exploited,
  epss,
  noFix,
  mayAffect,
  counted,
}: {
  /** How many are exploited (a package row), or whether this one is (an advisory). */
  exploited: number | boolean
  epss: number | null
  noFix: number | boolean
  mayAffect?: number | boolean
  /** A package row: the marks carry counts. */
  counted?: boolean
}) {
  const n = (value: number | boolean) => (counted && typeof value === 'number' ? `${value} ` : '')
  return (
    <div className="flex shrink-0 flex-wrap justify-end gap-1.5">
      {!!exploited && (
        <Mark tip={TAG_TIP.exploited} strong>
          <Flame className="size-3.5" aria-hidden />
          {counted ? `${n(exploited)}exploited in the wild` : 'Exploited in the wild'}
        </Mark>
      )}
      {!!mayAffect && (
        <Mark tip={TAG_TIP.mayAffect}>{counted ? `${n(mayAffect)}may affect you` : 'May affect you'}</Mark>
      )}
      {!!noFix && (
        <Mark tip={TAG_TIP.noFix}>{counted ? `${n(noFix)}with no fix yet` : 'No fix yet'}</Mark>
      )}
      {epss !== null && (
        <Mark tip={TAG_TIP.epss}>
          {counted ? 'EPSS up to ' : 'EPSS '}
          {Math.round(epss)}%
        </Mark>
      )}
    </div>
  )
}
