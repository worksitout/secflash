// Plain words for threats: the one-line headline (Home and Monitoring's Overview, counted by
// package to update), what one package row says to do, what each mark means on hover, how long
// something has been open or took to fix, what each exposure means, which severity dot a threat
// gets, and whether a fix is a command to copy. What can't match stays honest: no match is never
// called safe.
// Uses: date-fns, src/api/types. Used by: pages/monitoring.
import { formatDistanceStrict } from 'date-fns'
import type { Severity, ThreatPackage, ThreatSummary } from '@/api/types'

export const NO_MATCH_TEXT =
  'No match means nothing matched your inventory, not that you’re safe. SecFlash only knows the packages your scans found, and looks for new threats on the timer under Schedules, hourly by default.'

export const MATCHING_OFF = 'Threat matching is off'

export const EXPOSURE_LABEL: Record<string, string> = {
  shipped: 'Ships to users',
  dev: 'Dev only',
  server: 'On the server',
}

const BADGE: Record<string, Severity> = {
  critical: 'critical',
  high: 'critical',
  medium: 'medium',
  low: 'info',
  unknown: 'info',
}

/** What each mark means, shown on hover and keyboard focus. */
export const TAG_TIP = {
  exploited:
    'On CISA’s list of holes attackers are known to use. It does not mean this server was attacked.',
  epss: 'EPSS: the estimated chance this hole gets used in an attack in the next 30 days.',
  noFix: 'No fixed version has been published yet, so there is nothing to update to.',
  mayAffect:
    'The product name matches something you run, but its version couldn’t be compared with the advisory.',
}

/** What the severity badge means, by the advisory's own rating (the worst one on a package row). */
export const SEVERITY_TIP: Record<string, string> = {
  critical: 'Critical: the advisory rates it 9.0 or higher out of 10 (CVSS).',
  high: 'Shown as Critical: the advisory rates it high, 7.0 to 8.9 out of 10 (CVSS).',
  medium: 'Medium: the advisory rates it 4.0 to 6.9 out of 10 (CVSS).',
  low: 'Info: the advisory rates it low, under 4.0 out of 10 (CVSS).',
  unknown: 'Info: the advisory gives no severity rating.',
}

const COMMAND = /^(npm|pip|go|bundle|cargo|composer|dotnet|dart|mix|sudo) /

/** The severity dot: high counts as critical, as on Issues. */
export const threatBadge = (severity: string): Severity => BADGE[severity] ?? 'info'

export const isCommand = (fix: string) => COMMAND.test(fix)

export const lasted = (from: string, to: string = new Date().toISOString()) =>
  formatDistanceStrict(new Date(from), new Date(to))

const count = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`

export const advisories = (n: number) => count(n, 'advisory', 'advisories')

/** "3 packages to update (5,304 advisories), 3 exploited in the wild, 1 with no fix yet". */
export function threatHeadline(s: ThreatSummary): string {
  const p = s.packages
  const parts: string[] = []
  if (p?.update)
    parts.push(`${count(p.update, 'package')} to update (${advisories(p.update_advisories ?? 0)})`)
  if (s.exploited) parts.push(`${s.exploited} exploited in the wild`)
  if (p?.no_fix) parts.push(`${count(p.no_fix, 'package')} with no fix yet`)
  return parts.join(', ') || 'No threats matched your inventory'
}

/** The one line a package row says to do: what updating closes, or that nothing can be done yet. */
export function whatToDo(p: ThreatPackage): string {
  if (p.view === 'fixed') return `Fixed: ${advisories(p.advisories)} closed.`
  if (p.malicious) return 'Remove this package.'
  if (!p.fixed_version) return `No fixed version yet for ${advisories(p.advisories)}.`
  const all = p.closes === p.advisories
  const closes = all ? `all ${advisories(p.closes)}` : `${p.closes} of ${advisories(p.advisories)}`
  return `Update to ${p.fixed_version}: closes ${p.advisories === 1 ? 'the advisory' : closes}.`
}
