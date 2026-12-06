// LoadTestFirewallNote: in the New scan modal's load test pane, a short note when the app's latest
// results show a web firewall in front (the waf_present check) or the last scan was blocked by the
// host (scan.summary.host_blocked): a load test from one machine will likely be blocked, so say
// what to do. Uses: hooks (useAppResults, useScans), HostBlockNote (hostBlocked), docs content, lucide.
// Used by: NewScanDialog.
import { ShieldAlert } from 'lucide-react'
import { Link } from 'react-router'
import { useAppResults, useScans } from '@/api/hooks'
import { hostBlocked } from '@/components/HostBlockNote'
import { HOST_BLOCK_PAGE } from '@/pages/docs/content/scanning'

interface Seen {
  /** The firewall's name, e.g. "Vercel Firewall", or "" when only a block showed it. */
  firewall: string
  /** Vendor of the block in the last scan, if one was noted. */
  blockedBy: string | null
}

/** What the latest results say about a firewall in front of the app, or null when nothing does. */
export function firewallSeen(
  results: { source: string; data: Record<string, unknown> }[] | undefined,
  lastScanSummary: unknown,
): Seen | null {
  const waf = results?.find((r) => r.source === 'waf_present' && r.data.detected === true)
  const evidence = waf?.data.evidence as { firewall?: unknown } | undefined
  const firewall = waf
    ? String(evidence?.firewall ?? waf.data.title ?? 'A web firewall').trim()
    : ''
  const block = hostBlocked(lastScanSummary)
  if (!waf && !block) return null
  return { firewall, blockedBy: block ? block.vendor || 'the host' : null }
}

export function LoadTestFirewallNote({ appId }: { appId: number }) {
  const results = useAppResults(appId)
  const scans = useScans(appId, 1)
  const seen = firewallSeen(results.data, scans.data?.[0]?.summary)
  if (!seen) return null
  const what = seen.firewall
    ? `${seen.firewall} sits in front of this app${
        seen.blockedBy ? `, and ${seen.blockedBy} blocked SecFlash in the last report` : ''
      }.`
    : `${seen.blockedBy === 'the host' ? 'The host' : seen.blockedBy} blocked SecFlash in the last report.`
  return (
    <div className="flex items-start gap-3 border-b border-line p-4 text-sm">
      <ShieldAlert className="size-5 shrink-0 text-medium" aria-hidden />
      <div className="space-y-1.5">
        <p className="font-medium">This site is behind a firewall</p>
        <p className="text-muted">
          {what} A load test sends every request from this one server, so the firewall will probably
          block or slow it down, and the numbers would measure the firewall instead of your app.
        </p>
        <p className="text-muted">
          Let this server&apos;s IP address through for the test and remove the exception after, or
          test a staging copy without the firewall.{' '}
          <Link
            to={`/docs/${HOST_BLOCK_PAGE}`}
            target="_blank"
            rel="noreferrer"
            className="text-fg underline underline-offset-2"
          >
            How to do that
          </Link>
        </p>
      </div>
    </div>
  )
}
