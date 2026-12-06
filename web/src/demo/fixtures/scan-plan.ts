// When each demo report ran: 12 weekly reports per app (r0 is the newest), plus what a push, a
// person or a re-check started in between. Reports are numbered oldest first across all apps. Every
// other fixture hangs off these keys, so a finding's "first seen in r5" is the same moment on the
// report, the issue's timeline, the trends and Monitoring.
// Uses: demo/fixtures/time, demo/fixtures/world. Used by: demo/fixtures (findings, scans, speed).
import { API, DOCS, SHOP } from './world'
import { ago } from './time'

export const WEEKLY_REPORTS = 12
const WEEK = 168

export const SITE_CHECKS = [
  'headers',
  'tls',
  'email_dns',
  'speed',
  'page_visit',
  'js_checks',
  'exposed',
  'attack_surface',
  'lookalike',
  're_static',
  're_probe',
  'waf_present',
  'cors',
  'dns_hygiene',
  'admin_panels',
]

/** How one report's check ended, when not cleanly. */
export interface PlannedOutcome {
  kind: 'partial'
  label: string
  note: string
  progress: string
}

export interface ScanPlan {
  id: number
  /** r0 to r11 for the weekly reports, or its own name; unique per app. */
  key: string
  app: number
  /** How long ago it started. */
  hours: number
  minutes: number
  kind: 'full' | 'custom' | 'recheck'
  trigger: 'schedule' | 'manual' | 'commit' | 'recheck'
  kinds: string[]
  /** The commit a push-started report looked at. */
  commit?: string
  /** The finding a re-check looked at. */
  recheckOf?: number
  outcomes?: Record<string, PlannedOutcome>
}

type Draft = Omit<ScanPlan, 'id'>

const CHECKS_BY_APP: Record<number, string[]> = {
  [SHOP]: [...SITE_CHECKS, 'code_scan', 'zap_baseline'],
  [DOCS]: SITE_CHECKS,
  [API]: [...SITE_CHECKS, 'code_scan', 'zap_baseline', 'zap_full', 'api_test'],
}
/** Attack-style checks: a person starts these, never a timer. */
const BY_HAND_ONLY = ['zap_full', 'api_test']
const FIRST_HOUR: Record<number, number> = { [SHOP]: 7, [DOCS]: 31, [API]: 55 }
const MINUTES: Record<number, number> = { [SHOP]: 21, [DOCS]: 12, [API]: 34 }

const lookalikeCut: PlannedOutcome = {
  kind: 'partial',
  label: 'Partial',
  note: 'Ran out of time; what it found so far is kept.',
  progress: '361 of 379 names checked',
}

function weekly(app: number): Draft[] {
  return Array.from({ length: WEEKLY_REPORTS }, (_, r) => {
    // A person ran the newest API report, with its attack-style checks.
    const byHand = r === 0 && app === API
    return {
      key: `r${r}`,
      app,
      hours: FIRST_HOUR[app] + r * WEEK,
      minutes: MINUTES[app] - (r % 3),
      kind: byHand ? 'custom' : 'full',
      trigger: byHand ? 'manual' : 'schedule',
      kinds: CHECKS_BY_APP[app].filter((k) => byHand || !BY_HAND_ONLY.includes(k)),
      outcomes: app === DOCS && r === 0 ? { lookalike: lookalikeCut } : undefined,
    }
  })
}

const CODE = ['code_scan']

const EXTRA: Draft[] = [
  {
    key: 'push1',
    app: SHOP,
    hours: 37,
    minutes: 3,
    kind: 'custom',
    trigger: 'commit',
    kinds: CODE,
    commit: '4e1f0a9c2b7d6e35',
  },
  {
    key: 'push2',
    app: SHOP,
    hours: 226,
    minutes: 3,
    kind: 'custom',
    trigger: 'commit',
    kinds: CODE,
    commit: 'b82c6d1ef3a07714',
  },
  {
    key: 'push3',
    app: API,
    hours: 118,
    minutes: 4,
    kind: 'custom',
    trigger: 'commit',
    kinds: CODE,
    commit: '7ac3e90d15fb2c48',
  },
  {
    key: 'check1',
    app: SHOP,
    hours: 92,
    minutes: 1,
    kind: 'recheck',
    trigger: 'recheck',
    kinds: ['headers'],
    recheckOf: 1003,
  },
  {
    key: 'speed1',
    app: DOCS,
    hours: 74,
    minutes: 4,
    kind: 'custom',
    trigger: 'manual',
    kinds: ['speed'],
  },
]

const drafts = [...[SHOP, DOCS, API].flatMap(weekly), ...EXTRA].sort((a, b) => b.hours - a.hours)

/** Every report, oldest first, with ids that follow that order. */
export const SCAN_PLANS: ScanPlan[] = drafts.map((d, i) => ({ ...d, id: 101 + i }))

export const planOf = (app: number, key: string) => {
  const hit = SCAN_PLANS.find((s) => s.app === app && s.key === key)
  if (!hit) throw new Error(`No demo report ${key} on app ${app}`)
  return hit
}

export const startedAt = (s: ScanPlan) => ago(s.hours)
export const finishedAt = (s: ScanPlan) => ago(s.hours - s.minutes / 60)
export const appPlans = (app: number) => SCAN_PLANS.filter((s) => s.app === app)
