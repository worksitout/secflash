// The one-line hints on the App Overview tiles: what each score is based on, how fresh it is and
// how it moved since the previous scan ("8 open issues · updated 2 hours ago (scan #14) · +4 since
// scan #13").
// Uses: src/api/types, lib/utils (ago), lib/uptime (checkEvery). Used by: OverviewPage and its test.
import type { TileBasis } from '@/api/types'
import { checkEvery } from '@/lib/uptime'
import { ago } from '@/lib/utils'

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

function fresh(b: TileBasis | undefined, verb = 'updated'): string {
  if (!b?.at) return 'not checked yet'
  return `${verb} ${ago(b.at)}${b.scan_id ? ` (report #${b.scan_id})` : ''}`
}

function change(b: TileBasis | undefined): string {
  if (b?.delta === undefined || b.since_scan_id === undefined) return ''
  if (b.delta === 0) return ` · no change since report #${b.since_scan_id}`
  return ` · ${b.delta > 0 ? '+' : ''}${b.delta} since report #${b.since_scan_id}`
}

export function tileTip(
  tile: 'security' | 'speed' | 'email' | 're_exposure' | 'ssl' | 'uptime',
  b: TileBasis | undefined,
  /** The app's saved timing, for how often uptime is checked. */
  uptimeMinutes?: number | null,
): string {
  switch (tile) {
    case 'security':
      return `${plural(b?.open ?? 0, 'open issue')} · ${fresh(b)}${change(b)}`
    case 're_exposure':
      return `${plural(b?.open ?? 0, 'open giveaway')} · ${fresh(b)}${change(b)}`
    case 'email':
      return `SPF, DKIM and DMARC · ${fresh(b, 'checked')}${change(b)}`
    case 'speed':
      return `${b?.strategy === 'desktop' ? 'Desktop' : 'Mobile'} performance · ${fresh(b, 'measured')}${change(b)}`
    case 'ssl':
      return `Certificate · ${fresh(b, 'checked')}`
    case 'uptime':
      return `Last 30 days · checked ${checkEvery(uptimeMinutes)}`
  }
}

export function severityTip(n: number, severity: string): string {
  return n === 0 ? `No open ${severity} issues` : `Open the ${plural(n, `${severity} issue`)}`
}
