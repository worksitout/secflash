// hostBlocked: the block noted on a report's run when the app's host firewall blocked SecFlash
// (scan.summary.host_blocked, set by worker/jobs/host_blocks.py). The report shows its own note
// (report/ReportHead); the scan page's card that lived here went with that page.
// Uses: nothing. Used by: LoadTestFirewallNote.

export interface HostBlocked {
  vendor: string
  kind: string
  evidence: string
  check: string
}

/** The block noted on a scan's summary, if any. */
export function hostBlocked(summary: unknown): HostBlocked | null {
  const hb = (summary as { host_blocked?: HostBlocked } | null)?.host_blocked
  return hb && typeof hb.evidence === 'string' ? hb : null
}
