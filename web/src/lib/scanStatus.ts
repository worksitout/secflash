// What a scan's status allows: still going (queued, running, or stopping after a cancel), partly
// failed, and which of Cancel, Retry and Delete apply. Plus the attack-style checks a retry would
// run again (the dashboard warns before those).
// Uses: api/types (Scan), lib/scanChecks. Used by: hooks, ScanRow, ScanActions, ReportPage, toasts.
import type { Scan } from '@/api/types'
import { ALL_CHECKS } from '@/lib/scanChecks'

type ScanLike = Pick<Scan, 'status' | 'summary'> & { kind?: string }

export const isLiveStatus = (status: string) =>
  status === 'queued' || status === 'running' || status === 'cancelling'

export const isPartial = (s: ScanLike) =>
  s.status === 'done' && Boolean((s.summary as { failed_checks?: string[] }).failed_checks?.length)

export const canCancel = (s: ScanLike) => s.status === 'queued' || s.status === 'running'

export const canRetry = (s: ScanLike) =>
  s.status === 'failed' || s.status === 'cancelled' || isPartial(s)

export const canDelete = (s: ScanLike) =>
  s.status === 'done' || s.status === 'failed' || s.status === 'cancelled'

const ATTACK = new Map(ALL_CHECKS.filter((c) => c.attack).map((c) => [c.kind, c.title]))

/** Titles of the attack-style checks this scan ran (a retry runs them again). */
export function attackChecks(s: ScanLike): string[] {
  const kinds = (s.summary as { kinds?: string[] }).kinds ?? (s.kind ? [s.kind] : [])
  return kinds.filter((k) => ATTACK.has(k)).map((k) => ATTACK.get(k) ?? k)
}
