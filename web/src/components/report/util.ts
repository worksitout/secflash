// Small helpers for the report: severity words, score colour classes, counts text, dates and
// durations, and the list of every row (one per kind) for the severity popover and jumps.
// Uses: src/api/report. Used by: src/components/report/*, pages/reports/ReportPage.
import type { ReportData, ReportGroup, Row, Sev, Sub } from '@/api/report'

export const SEV: Record<Sev, string> = {
  critical: 'Fix now',
  medium: 'Fix soon',
  info: 'Good to know',
}
export const SEVS: Sev[] = ['critical', 'medium', 'info']
export const DOT: Record<Sev | 'ok', string> = {
  critical: 'bg-critical',
  medium: 'bg-medium',
  info: 'bg-info',
  ok: 'bg-ok',
}

/** 90+ green, 50-89 orange, under 50 red (the design doc's scale). */
export function scoreText(n: number | null | undefined): string {
  if (n == null) return 'text-muted'
  return n >= 90 ? 'text-ok' : n >= 50 ? 'text-medium' : 'text-critical'
}
export function scoreBg(n: number | null | undefined): string {
  if (n == null) return 'bg-line'
  return n >= 90 ? 'bg-ok' : n >= 50 ? 'bg-medium' : 'bg-critical'
}

export function countText(c: Record<Sev, number>): string {
  const parts = SEVS.filter((k) => c[k]).map((k) => `${c[k]} ${SEV[k].toLowerCase()}`)
  return parts.length ? parts.join(' · ') : 'Nothing open'
}

export function shortDate(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : ''
}
export function longDate(iso: string | null | undefined): string {
  return iso
    ? new Date(iso).toLocaleString('en-GB', {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
    : 'not finished'
}

export function duration(s: number | null | undefined): string {
  if (s == null) return ''
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  const rest = s % 60
  if (m < 60) return rest ? `${m} m ${rest} s` : `${m} min`
  return `${Math.floor(m / 60)} h ${m % 60} m`
}

/** "First seen today" / "First seen 9 Oct". */
export function seenText(iso: string): string {
  const d = new Date(iso)
  const today = new Date()
  return d.toDateString() === today.toDateString()
    ? 'First seen today'
    : `First seen ${shortDate(iso)}`
}

/** Every subgroup of a group, both devices for Speed. */
export function subsOf(g: ReportGroup, device?: string): Sub[] {
  if (g.devices) {
    const d = g.devices.find((x) => x.key === device) ?? g.devices[0]
    return [...(d?.subgroups ?? []), ...(g.shared ?? [])]
  }
  return g.subgroups ?? []
}

export interface Located {
  row: Row
  group: string
  device: string | null
}

/** One entry per row key across the report (a finding on both devices is one entry). */
export function allRows(r: ReportData): Located[] {
  const seen = new Map<string, Located>()
  for (const g of r.groups) {
    const devices = g.devices?.length ? g.devices.map((d) => d.key) : [null]
    for (const d of devices) {
      for (const s of subsOf(g, d ?? undefined)) {
        for (const row of s.rows) {
          if (!seen.has(row.key)) seen.set(row.key, { row, group: g.key, device: d })
        }
      }
    }
  }
  return [...seen.values()]
}

export const rowDomId = (key: string) => `f-${key.replace(/[^A-Za-z0-9-]/g, '-')}`
