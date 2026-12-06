// Detections for the Monitoring pages: each one as a Monitoring row (so the filter bar, the list and
// the panel treat it like every other row), what to say when the host watch isn't giving answers
// or can't read this box's logins, how sure a kind of detection is, the one-line state for
// Overview, and which techniques of the coverage map a real detection hit.
// Uses: api/hooks-detections, lib/attackCoverage, lib/monitorFilters, lib/monitoringPages,
// pages/monitoring/types.
// Used by: pages/monitoring (DetectionsPage, DetectionRows, OverviewPage, CoveragePage), tests.
import type { Detection, WatchState } from '@/api/hooks-detections'
import type { Severity } from '@/api/types'
import type { MonitorRow } from '@/pages/monitoring/types'
import { COVERAGE } from './attackCoverage'
import { DEFAULT_MONITOR_FILTERS, writeMonitorFilters } from './monitorFilters'
import { monitoringPath } from './monitoringPages'

export function detectionRows(items: Detection[]): MonitorRow[] {
  return items.map((d) => ({
    id: `detection-${d.id}`,
    severity: d.severity as Severity,
    title: d.title,
    source: { type: 'server', name: d.server_name, project: '' },
    at: d.at,
    tag: d.code,
    status: d.status,
    words: `${d.code} ${d.item} ${d.detail} ${d.techniques.map((t) => `${t.id} ${t.name}`).join(' ')}`,
    detection: d,
  }))
}

export interface WatchWords {
  /** Overview's line. */
  line: string
  /** The Detections page: a title and one or two sentences. */
  title: string
  text: string
}

const NOTHING_WATCHES =
  'Nothing is watching the box, so an empty page here doesn’t mean nothing happened.'

/** Why the host watch has no answers, by the API's reason. */
export const NOT_WATCHING: Record<string, WatchWords> = {
  hosted: {
    line: 'Not part of the hosted version',
    title: 'Host watch isn’t part of the hosted version',
    text: 'It reads the box SecFlash runs on, and in the hosted version that box isn’t yours.',
  },
  not_set_up: {
    line: 'Not set up',
    title: 'Host watch isn’t running',
    text: `It needs this server’s inside checks, which aren’t set up. ${NOTHING_WATCHES}`,
  },
  off: {
    line: 'Off',
    title: 'Host watch is off',
    text: NOTHING_WATCHES,
  },
  waiting: {
    line: 'Waiting for the first look',
    title: 'Waiting for the first look',
    text: 'The first look records what the box looks like now and stays quiet. Changes after it show here.',
  },
}

/** Overview's attack detection line. */
export function watchLine(state: WatchState): string {
  if (state.reason === 'failed') return 'The last look failed'
  const stopped = NOT_WATCHING[state.reason]
  if (stopped) return stopped.line
  const n = state.new_last_7_days
  return n ? `${n} new in the last 7 days` : 'Nothing new in the last 7 days'
}

/** The API's part names, as they read inside a sentence. */
const PART_WORDS: Record<string, string> = {
  accounts: 'accounts',
  admin_groups: 'admin groups',
  ssh_keys: 'SSH keys',
  sudoers: 'sudo rules',
  pam: 'PAM files',
  cron: 'cron',
  systemd: 'systemd units',
  preload: 'ld.so.preload',
  ports: 'listening ports',
  cpu: 'processes',
  sent: 'bytes sent',
  outbound: 'outbound connections',
  events: 'logins, processes and traffic',
}

type Unread = WatchState['unread']

/** The part that says this box's logins can't be read; it gets a sentence of its own. */
export const loginsUnread = (state: WatchState) => state.unread.find((u) => u.part === 'logins')

export const otherUnread = (state: WatchState): Unread =>
  state.unread.filter((u) => u.part !== 'logins')

export const unreadWords = (unread: Unread): string =>
  new Intl.ListFormat('en', { type: 'conjunction' }).format(
    unread.map((u) => PART_WORDS[u.part] ?? u.part),
  )

/** How sure a kind of detection is, as the API's level reads. */
export const SURE: Record<string, string> = { high: 'High', medium: 'Medium', low: 'Low' }

/** A matrix cell is a technique; a detection may name one of its sub-techniques. */
const parent = (id: string) => id.split('.')[0]

/** The coverage map's techniques a detection landed on, with when each was last seen and the
 * detections themselves, newest first. One that was marked as expected is your own work, so it
 * doesn't count. */
export function coverageHits(items: Detection[]): {
  hits: ReadonlySet<string>
  lastSeen: Record<string, string>
  landed: Record<string, Detection[]>
} {
  const lastSeen: Record<string, string> = {}
  const landed: Record<string, Detection[]> = {}
  const seen = items.filter((d) => d.status === 'new')
  for (const [name, entry] of Object.entries(COVERAGE)) {
    if (!entry.live) continue
    const on = seen
      .filter((d) => d.techniques.some((t) => parent(t.id) === parent(entry.id)))
      .sort((a, b) => b.at.localeCompare(a.at))
    if (!on.length) continue
    landed[name] = on
    lastSeen[name] = on[0].at
  }
  return { hits: new Set(Object.keys(lastSeen)), lastSeen, landed }
}

/** Where a detection lives: the Detections page, searched for it across the 30 days it keeps. */
export function detectionLink(d: Detection): string {
  const query = writeMonitorFilters({ ...DEFAULT_MONITOR_FILTERS, time: '30d', q: d.title })
  return `${monitoringPath('detections')}?${query}`
}
