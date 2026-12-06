// KeyStatus: what the service that issued a leaked key answered when the code scan asked it
// (evidence `key_status`, there only when key checks are on in Settings): still works, revoked
// or not checked. Plain coloured text with a small square mark.
// Uses: src/lib/utils. Used by: report/Evidence, tests.
import { cn } from '@/lib/utils'

const STATUS = {
  works: ['Still works', 'text-critical-text'],
  revoked: ['Revoked', 'text-ok-text'],
  not_checked: ['Not checked', 'text-muted'],
} as const

export type KeyStatusKind = keyof typeof STATUS

/** The status a finding's evidence carries; undefined when the scan didn't ask. */
export function keyStatus(evidence: unknown): KeyStatusKind | undefined {
  if (typeof evidence !== 'object' || evidence === null) return undefined
  const v = (evidence as Record<string, unknown>).key_status
  return typeof v === 'string' && v in STATUS ? (v as KeyStatusKind) : undefined
}

export function KeyStatus({ status }: { status: KeyStatusKind }) {
  const [label, colour] = STATUS[status]
  return (
    <span
      className={cn('inline-flex items-center gap-1.5 font-medium', colour)}
      data-key-status={status}
    >
      <span aria-hidden className="size-2 shrink-0 bg-current" />
      {label}
    </span>
  )
}
