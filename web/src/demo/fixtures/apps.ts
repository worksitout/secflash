// The app pages' data: each app as the API sends it, its Overview summary and tile hints, trends,
// uptime, what its JavaScript gives away and its two test accounts (only Harbor Shop has them).
// Uses: api/types, api/schema, demo/fixtures (app-results, findings, report-meta, scan-plan, scans,
// scores, speed, time, world). Used by: demo/fixtures (reports, home), demo/routes.
import type { components } from '@/api/schema'
import type {
  App,
  AppSummary,
  ScoreBasisInfo,
  TileBasis,
  TrendsData,
  UptimeData,
  UptimeDay,
  UptimeDays,
} from '@/api/types'
import { certDaysLeft } from './app-results'
import { openFindings, SEEDS, statusOf, toFinding } from './findings'
import { type GroupKey, groupSources, RE_WEIGHTS } from './report-meta'
import { appPlans, finishedAt, planOf, type ScanPlan } from './scan-plan'
import { previousPlan } from './scans'
import { average, planScores } from './scores'
import { deviceScore } from './speed'
import { ago, dayAgo, daysAgo, hoursSince } from './time'
import { API, APP_BASES, appBase, ARCHIVED_APP, DOCS, SHOP } from './world'

type ReExposure = components['schemas']['ReExposureOut']
type TestAccounts = components['schemas']['TestAccountsOut']
type TestAccount = components['schemas']['TestAccountOut']

const newest = (app: number) => planOf(app, 'r0')
const known = (id: number) => appBase(id).id

export function appOut(id: number): App {
  const app = appBase(id)
  const open = openFindings(app.id)
  const count = (sev: string) => open.filter((f) => f.severity === sev).length
  return {
    ...app,
    last_scan_at: finishedAt(appPlans(app.id)[appPlans(app.id).length - 1]),
    open_issues: { critical: count('critical'), medium: count('medium'), info: count('info') },
  }
}

/** The Archived view lists the one archived app, with its last report from before it stopped. */
export const appList = (q: URLSearchParams): App[] =>
  q.get('archived') === 'true'
    ? [
        {
          ...ARCHIVED_APP,
          last_scan_at: daysAgo(41),
          open_issues: { critical: 0, medium: 2, info: 4 },
        },
      ]
    : APP_BASES.filter(
        (a) => !q.get('project_id') || String(a.project_id) === q.get('project_id'),
      ).map((a) => appOut(a.id))

/** Minutes down per day, by how many days ago. */
export const OUTAGES: Record<number, Record<number, number>> = {
  [SHOP]: { 9: 18, 23: 4 },
  [DOCS]: {},
  [API]: { 3: 3, 16: 41, 58: 12 },
}

const RESPONSE_MS: Record<number, number> = { [SHOP]: 184, [DOCS]: 92, [API]: 137 }

function uptimeDays(app: number, days: number): UptimeDay[] {
  return Array.from({ length: days }, (_, i) => {
    const back = days - 1 - i
    return { date: dayAgo(back), down_minutes: OUTAGES[app][back] ?? 0 }
  })
}

const fraction = (app: number, days: number) => {
  const down = uptimeDays(app, days).reduce((n, d) => n + d.down_minutes, 0)
  return Number((1 - down / (days * 1440)).toFixed(5))
}

/** The average response time over a range: a little slower over longer ones. */
const averageMs = (app: number, days: number) => RESPONSE_MS[app] + Math.round(days / 10)

export function uptimeOf(id: number, asked = 30): UptimeData {
  const app = known(id)
  const days: UptimeDays = asked === 7 || asked === 90 ? asked : 30
  const responseDays = Math.min(days, 30)
  return {
    available: true,
    known: true,
    healthy: true,
    last_check: ago(0.03),
    response_time_ms: RESPONSE_MS[app],
    errors: [],
    uptime: { '24h': 1, '7d': fraction(app, 7), '30d': fraction(app, 30) },
    days: uptimeDays(app, days),
    period: {
      days,
      uptime: fraction(app, days),
      response_time_ms: averageMs(app, responseDays),
      response_days: responseDays,
    },
    recent: Array.from({ length: 20 }, (_, i) => ({
      timestamp: ago(i * 0.05),
      success: true,
      response_time_ms: RESPONSE_MS[app] + ((i * 13) % 40),
    })),
  }
}

function tileBasis(plan: ScanPlan, group: 'security' | 'speed' | 'email' | 'exposure'): TileBasis {
  const prev = previousPlan(plan)
  const now = planScores(plan).groups[group]
  const was = prev ? planScores(prev).groups[group] : undefined
  const counted: Record<string, string[]> = {
    security: ['security', 'scripts', 'privacy'],
    email: ['email'],
    exposure: ['re'],
    speed: [],
  }
  const open = openFindings(plan.app).filter((f) => counted[group].includes(f.category)).length
  return {
    at: finishedAt(plan),
    scan_id: plan.id,
    open,
    ...(typeof now === 'number' && typeof was === 'number' && prev
      ? { delta: now - was, since_scan_id: prev.id }
      : {}),
    ...(group === 'speed' ? { strategy: 'mobile' } : {}),
  }
}

function rests(plan: ScanPlan, group: GroupKey): ScoreBasisInfo {
  const ran = groupSources(group).filter((k) => plan.kinds.includes(k)).length
  return { ran, of: ran, scan_id: plan.id }
}

export function appSummary(id: number): AppSummary {
  const app = known(id)
  const plan = newest(app)
  const groups = planScores(plan).groups
  const up = fraction(app, 30)
  const speed = deviceScore(plan, 'mobile')
  const scores = {
    security: groups.security ?? null,
    speed,
    uptime: Math.round(up * 100),
    email: groups.email ?? null,
    re_exposure: groups.exposure ?? null,
  }
  const o = appOut(app).open_issues
  return {
    app_id: app,
    scores: { ...scores, overall: average(Object.values(scores)) },
    // The newest weekly report ran every check of each group.
    score_basis: {
      security: rests(plan, 'security'),
      speed: rests(plan, 'speed'),
      email: rests(plan, 'email'),
      re_exposure: rests(plan, 'exposure'),
    },
    visit_block: null,
    basis: {
      security: tileBasis(plan, 'security'),
      speed: tileBasis(plan, 'speed'),
      email: tileBasis(plan, 'email'),
      re_exposure: tileBasis(plan, 'exposure'),
      ssl: { at: finishedAt(plan), scan_id: plan.id },
    },
    open_issues: { critical: o.critical ?? 0, medium: o.medium ?? 0, info: o.info ?? 0 },
    uptime: { available: true, healthy: true, uptime_30d: up, days: uptimeDays(app, 30) },
    ssl_days_left: certDaysLeft(app),
    email_verdict: 'Someone can send email pretending to be you.',
  }
}

function stats(values: number[]) {
  if (!values.length) return { count: 0, median_days: null, average_days: null }
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
  const mean = values.reduce((a, b) => a + b, 0) / values.length
  return {
    count: values.length,
    median_days: Number(median.toFixed(1)),
    average_days: Number(mean.toFixed(1)),
  }
}

const SEVERITIES = ['critical', 'medium', 'info'] as const

function timeToFix(app: number, days: number): TrendsData['time_to_fix'] {
  const since = daysAgo(days)
  const fixed = SEEDS.filter((s) => s.app === app && statusOf(s) === 'fixed')
    .map(toFinding)
    .filter((f) => f.fixed_at && f.fixed_at >= since)
  const took = (sev: string) =>
    fixed
      .filter((f) => f.severity === sev)
      .map((f) => (Date.parse(f.fixed_at ?? '') - Date.parse(f.first_seen)) / 86_400_000)
  const critical = openFindings(app).filter((f) => f.severity === 'critical')
  const oldest = Math.max(...critical.map((f) => hoursSince(f.first_seen) / 24), -1)
  return {
    overall: stats(SEVERITIES.flatMap(took)),
    by_severity: {
      critical: stats(took('critical')),
      medium: stats(took('medium')),
      info: stats(took('info')),
    },
    oldest_open_critical_days: oldest < 0 ? null : Number(oldest.toFixed(1)),
  }
}

export function trendsOf(id: number, days: number): TrendsData {
  const app = known(id)
  const since = daysAgo(days)
  // One line per full report: a single check has no score for the other groups.
  const plans = appPlans(app).filter((p) => p.kinds.length > 1 && finishedAt(p) >= since)
  const shown = Math.min(days, 90)
  const daily = uptimeDays(app, shown).map((d) => ({
    date: d.date,
    percent: Number((100 - (d.down_minutes / 1440) * 100).toFixed(2)),
  }))
  return {
    days,
    reports: plans.length,
    scores: plans.map((p) => {
      const g = planScores(p).groups
      return {
        scan_id: p.id,
        at: finishedAt(p),
        security: g.security ?? null,
        exposure: g.exposure ?? null,
        speed: g.speed ?? null,
        email: g.email ?? null,
      }
    }),
    open_issues: plans.map((p) => ({
      scan_id: p.id,
      at: finishedAt(p),
      ...planScores(p).open_counts,
    })),
    uptime: {
      available: true,
      days: daily,
      percent: Number((fraction(app, shown) * 100).toFixed(2)),
      covers_days: shown,
    },
    time_to_fix: timeToFix(app, days),
  }
}

const GIVEAWAYS: [string, string, string[]][] = [
  ['source', 'Your original source code', ['re.source_map_public']],
  ['keys', 'Secret keys', ['re.dom_secret_key']],
  ['readable', 'Readable, unminified code', ['re.bundle_readable', 're.dev_build']],
  ['api_map', 'A map of your API', ['re.graphql_introspection', 're.openapi_public']],
  ['routes', 'Hidden admin routes', ['re.hidden_routes']],
  ['hosts', 'Internal or staging servers', ['re.internal_urls']],
  ['debug', 'Debug pages', ['re.debug_endpoints']],
  ['errors', 'Stack traces from your errors', ['re.verbose_errors']],
  ['data', 'Extra user data in API responses', ['re.overexposed_response']],
  ['logic', 'Logic or secrets done in the browser', ['re.client_side_signing']],
  ['calls', 'Unlimited API calls', ['re.api_no_rate_limit']],
  ['database', 'Database tables anyone can read', ['re.supabase_readable']],
  ['buckets', 'Public storage buckets', ['re.public_buckets']],
  ['files', 'Backups, dumps, logs or settings files', ['re.exposed_files']],
  [
    'dom',
    'Data, tokens or admin links in the page HTML',
    ['re.dom_state_data', 're.dom_tokens', 're.dom_hidden_admin'],
  ],
]

const REVEALED: Record<number, Pick<ReExposure, 'framework' | 'endpoints' | 'routes'>> = {
  [SHOP]: {
    framework: 'next',
    endpoints: [
      {
        method: 'GET',
        url: '/api/cart',
        file: 'https://shop.harborgoods.example/_next/static/chunks/8124-a19c.js',
      },
      {
        method: 'POST',
        url: '/api/cart/{x}',
        file: 'https://shop.harborgoods.example/_next/static/chunks/8124-a19c.js',
      },
      {
        method: 'GET',
        url: '/api/search',
        file: 'https://shop.harborgoods.example/_next/static/chunks/main-3fa1.js',
      },
      {
        method: 'POST',
        url: '/api/checkout',
        file: 'https://shop.harborgoods.example/_next/static/chunks/checkout-77b2.js',
      },
    ],
    routes: [
      { path: '/admin', file: 'https://shop.harborgoods.example/_next/static/chunks/main-3fa1.js' },
      {
        path: '/admin/refunds',
        file: 'https://shop.harborgoods.example/_next/static/chunks/main-3fa1.js',
      },
      {
        path: '/account/orders/{x}',
        file: 'https://shop.harborgoods.example/_next/static/chunks/main-3fa1.js',
      },
    ],
  },
  [DOCS]: {
    framework: 'astro',
    endpoints: [
      {
        method: 'GET',
        url: '/search-index.json',
        file: 'https://docs.harborgoods.example/assets/search.js',
      },
    ],
    routes: [],
  },
  [API]: {
    framework: 'plain',
    endpoints: [
      {
        method: 'GET',
        url: '/openapi.json',
        file: 'https://api.harborgoods.example/assets/redoc.js',
      },
    ],
    routes: [],
  },
}

export function reExposure(id: number): ReExposure {
  const app = known(id)
  const open = SEEDS.filter(
    (s) => s.app === app && statusOf(s) === 'open' && RE_WEIGHTS[s.check_id],
  )
  const hit = (ids: string[]) => open.some((s) => ids.includes(s.check_id))
  const ordered = [...open].sort((a, b) => RE_WEIGHTS[b.check_id] - RE_WEIGHTS[a.check_id])
  return {
    app_id: app,
    score: planScores(newest(app)).groups.exposure ?? null,
    checked: true,
    gives_away: GIVEAWAYS.map(([key, label, ids]) => ({
      key,
      label,
      exposed: hit(ids),
      note: null,
    })),
    unreadable_files: [],
    ...REVEALED[app],
    plan: ordered.map((s) => {
      const f = toFinding(s)
      return {
        id: f.id,
        check_id: f.check_id,
        severity: f.severity,
        weight: RE_WEIGHTS[f.check_id],
        title: f.title,
        location: f.location,
        summary: f.summary,
        fix: f.fix,
        fix_prompt: `SecFlash found: ${f.title}. Where: ${f.location}.\nFix: ${f.fix}`,
      }
    }),
  }
}

export const speedPagesOf = (id: number) => ({
  pages: (appBase(id).pages ?? []).map((p) => ({
    url: p.url,
    label: p.label,
    source: 'saved',
    legal: false,
  })),
  total: appBase(id).pages?.length ?? 0,
  max: 20,
  out_of_scope: 0,
})

/** One made-up test account of Harbor Shop, signing in with its login form. Secrets are only
 * ever "set", as the API sends them. */
const shopAccount = (slot: 'a' | 'b', name: string): TestAccount => ({
  slot,
  method: 'form',
  login_url: 'https://shop.harborgoods.example/login',
  username: `${name}.test@harborgoods.example`,
  identifier: `${name}.test@harborgoods.example`,
  user_selector: null,
  pass_selector: null,
  submit_selector: null,
  api_origin: null,
  password_set: true,
  cookie_set: false,
  authorization_set: false,
  ready: true,
})

/** The accounts for the logged-in visit: Harbor Shop has both set, the other apps none. */
export const testAccountsOf = (id: number): TestAccounts =>
  known(id) === SHOP
    ? { a: shopAccount('a', 'ana'), b: shopAccount('b', 'ben'), ready: true }
    : { a: null, b: null, ready: false }
