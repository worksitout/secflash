// Monitoring: what changed in the last 30 days (from each finding's real timeline, plus a few
// changes the hourly look saw on the apps themselves and one a hosting check saw in an account),
// two pull request reviews, each repo's code facts, the finished setup steps, and the Schedules
// board. The feed, the reviews and the code rows keep to the project or app asked for, as the real
// API does. Timers, their options and the words are the real ones from
// api/app/services (schedules, schedule_board, monitoring_setup).
// Uses: api/hooks-monitoring, api/types, demo/fixtures (findings, scan-plan, threats, time, world).
// Used by: demo/routes.
import type {
  CodeWatch,
  DriftStatus,
  FeedRow,
  MonitoringSetup,
  ReviewRow,
} from '@/api/hooks-monitoring'
import type { ScheduleBoard, ScheduleCheck, ScheduleUptime } from '@/api/types'
import { SEEDS, statusOf, timeline } from './findings'
import { appPlans, finishedAt, planOf } from './scan-plan'
import { scoped } from './threats'
import { ago, ahead, dayAgo, daysAgo } from './time'
import { APP_BASES, appBase, DOCS, projectName, SERVER_ID, SERVER_NAME, SHOP } from './world'

const CHANGES: Record<string, string> = {
  first_seen: 'new',
  fixed: 'fixed',
  came_back: 'came_back',
}
const PACKAGE_CHECKS = ['code.dependency', 'code.exploited', 'code.malicious']
const SHORT_COMMIT = 7

/** What the hourly look saw change: [id, app, hours ago, severity, title, old value, new value].
 * The new script is the one the Shop's report then found on its page visit (demo/fixtures/alerts). */
const DRIFT: [number, number, number, string, string, string, string][] = [
  [
    4,
    SHOP,
    7.2,
    'medium',
    'New third-party script from cdn.examplechat.example',
    'none',
    'https://cdn.examplechat.example/widget.js',
  ],
  [
    3,
    SHOP,
    26,
    'info',
    'Certificate renewed',
    `Let's Encrypt, expires ${dayAgo(-28)}`,
    `Let's Encrypt, expires ${dayAgo(-89)}`,
  ],
  [
    2,
    SHOP,
    50,
    'info',
    'The app’s own scripts changed: 2 files',
    '/_next/static/chunks/main-3f2a1b9c0d4e5f6a.js\n/_next/static/chunks/webpack-91c0de4177aa02b3.js',
    '/_next/static/chunks/main-77c0de41b2a3f9e0.js\n/_next/static/chunks/webpack-0b6e2d18c44f71a5.js',
  ],
  [
    1,
    DOCS,
    100,
    'info',
    'Security header changed: referrer-policy',
    'no-referrer-when-downgrade',
    'strict-origin-when-cross-origin',
  ],
]

/** What a Hetzner check saw change since the one before: the rule behind the Cloud page's SSH
 * finding (demo/fixtures/cloud). It belongs to the account, so it names no app or project. */
const HOSTING_CHANGE: FeedRow = {
  id: 1,
  source: 'hosting',
  finding_id: null,
  change: 'changed',
  status: '',
  severity: 'medium',
  title: 'Firewall harbor-fw: what it lets in',
  code: '',
  app_id: null,
  app_name: 'Hetzner Cloud',
  project: '',
  repo: '',
  at: ago(31),
  push: false,
  commit: '',
  package: false,
  old_value:
    'tcp 22 from 203.0.113.7/32\ntcp 443 from 0.0.0.0/0, ::/0\ntcp 80 from 0.0.0.0/0, ::/0',
  new_value:
    'tcp 22 from 0.0.0.0/0, ::/0\ntcp 443 from 0.0.0.0/0, ::/0\ntcp 80 from 0.0.0.0/0, ::/0',
}

function driftRows(): FeedRow[] {
  return DRIFT.map(([id, appId, hours, severity, title, old_value, new_value]) => {
    const app = appBase(appId)
    return {
      id,
      source: 'drift',
      finding_id: null,
      change: 'changed',
      status: '',
      severity,
      title,
      code: '',
      app_id: app.id,
      app_name: app.name,
      project: projectName(app.project_id),
      repo: '',
      at: ago(hours),
      push: false,
      commit: '',
      package: false,
      old_value,
      new_value,
    }
  })
}

/** GET /api/monitoring/drift: the hourly checks run and the last look read everything. */
export const DRIFT_STATUS: DriftStatus = { off: false, last_at: ago(0.2), unread: [] }

/** Whether an app is inside the scope a request asks for (?project_id=&app_id=). */
function inScope(q: URLSearchParams | undefined, appId: number | null): boolean {
  const project = q?.get('project_id')
  const app = q?.get('app_id')
  if (!project && !app) return true
  if (appId === null) return false // a hosting account belongs to no project
  return (
    (!project || String(appBase(appId).project_id) === project) && (!app || String(appId) === app)
  )
}

/** GET /api/monitoring/feed: each issue's timeline over 30 days and what changed on the apps, newest
 * first, inside the scope asked for. */
export const monitorFeed = (q?: URLSearchParams): FeedRow[] =>
  allFeed().filter((r) => inScope(q, r.app_id))

/** GET /api/monitoring/reviews, inside the scope asked for. */
export const monitorReviews = (q?: URLSearchParams): ReviewRow[] =>
  allReviews().filter((r) => inScope(q, r.app_id))

/** GET /api/monitoring/code: each app with a repo, its newest scan, open code issues and open
 * advisories on its packages. */
export function codeWatch(q?: URLSearchParams): CodeWatch[] {
  return APP_BASES.filter((a) => a.repo && inScope(q, a.id)).map((a) => {
    const open = SEEDS.filter(
      (s) => s.app === a.id && s.source === 'code_scan' && statusOf(s) === 'open',
    )
    const count = (severity: string) => open.filter((s) => s.severity === severity).length
    const newest = [...appPlans(a.id)].sort((x, y) => x.hours - y.hours)[0]
    return {
      app_id: a.id,
      last_scan_at: newest ? finishedAt(newest) : null,
      open_issues: { critical: count('critical'), medium: count('medium'), info: count('info') },
      advisories: scoped(null, String(a.id)).filter((t) =>
        t.matches.some((m) => m.source_type === 'app_sbom' && m.state !== 'fixed'),
      ).length,
    }
  })
}

function allFeed(): FeedRow[] {
  const since = daysAgo(30)
  const out: FeedRow[] = []
  for (const s of SEEDS) {
    const status = statusOf(s)
    if (status === 'ignored' || status === 'expected') continue
    const app = appBase(s.app)
    const pushes = appPlans(s.app).filter((p) => p.commit)
    timeline(s).forEach((e, i) => {
      const change = CHANGES[e.kind]
      if (!change || e.at < since) return
      const push = pushes.find((p) => e.at <= finishedAt(p) && e.at >= ago(p.hours))
      out.push({
        id: s.id * 10 + i,
        source: 'issue',
        finding_id: s.id,
        change,
        status,
        severity: s.severity,
        title: s.title,
        code: s.code,
        app_id: app.id,
        app_name: app.name,
        project: projectName(app.project_id),
        repo: app.repo ?? '',
        at: e.at,
        push: Boolean(push),
        commit: push?.commit?.slice(0, SHORT_COMMIT) ?? '',
        package: PACKAGE_CHECKS.includes(s.check_id),
        old_value: '',
        new_value: '',
      })
    })
  }
  return [...out, ...driftRows(), HOSTING_CHANGE].sort((a, b) => b.at.localeCompare(a.at))
}

/** The Shop's open pull request fails on a key it adds, and the API's last one passed. */
function allReviews(): ReviewRow[] {
  const shop = appBase(SHOP)
  const api = APP_BASES.find((a) => a.repo && a.id !== SHOP) ?? shop
  const row = (app: typeof shop, id: number, number: number, title: string, commit: string) => ({
    id,
    app_id: app.id,
    app_name: app.name,
    project: projectName(app.project_id),
    repo: app.repo ?? '',
    number,
    title,
    url: `https://github.com/${app.repo}/pull/${number}`,
    commit: commit.slice(0, SHORT_COMMIT),
    status: 'done',
    error: '',
    more_items: 0,
    removed: [],
    unchecked: [],
    not_posted: '',
  })
  const blob = `https://github.com/${shop.repo}/blob/9d41c07be2a6f358`
  return [
    {
      ...row(shop, 2, 48, 'Add gift card checkout', '9d41c07be2a6f358'),
      at: ago(3),
      verdict: 'fail',
      severity: 'critical',
      items: [
        {
          code: 'SF-SEC-701',
          severity: 'critical',
          title: 'A stripe-access-token was committed in lib/giftcards.ts',
          summary: 'It is still in this file in the newest commit, and in the git history.',
          fix: 'Rotate it: revoke it at the service that issued it and create a new one. Then remove it from the file and keep secrets out of the repo (environment variables or a secrets manager).',
          file: 'lib/giftcards.ts',
          line: 12,
          link: `${blob}/lib/giftcards.ts#L12`,
          dev_only: false,
          on_live_site: false,
          known_exploited: false,
          epss_percent: null,
        },
        {
          code: 'SF-SEC-704',
          severity: 'medium',
          title: 'SQL built from strings in app/api/giftcards/route.ts:31',
          summary: 'A query is put together from text and a value.',
          fix: 'Pass values as query parameters instead of building the SQL text.',
          file: 'app/api/giftcards/route.ts',
          line: 31,
          link: `${blob}/app/api/giftcards/route.ts#L31`,
          dev_only: false,
          on_live_site: false,
          known_exploited: false,
          epss_percent: null,
        },
      ],
      added: [
        { ecosystem: 'npm', name: 'nanoid', version: '5.0.7', dev: false, was: '', major: false },
      ],
      changed: [
        {
          ecosystem: 'npm',
          name: 'stripe',
          version: '17.2.0',
          dev: false,
          was: '16.12.0',
          major: true,
        },
      ],
    },
    {
      ...row(api, 1, 112, 'Tidy the order export', '51e0b7a94c2d8f63'),
      at: ago(52),
      verdict: 'pass',
      severity: 'info',
      items: [],
      added: [],
      changed: [],
    },
  ]
}

const item = (
  id: string,
  title: string,
  detail: string,
  href: string,
  extra: { admin_only?: boolean; optional?: boolean } = {},
) => ({
  id,
  title,
  detail,
  done: true,
  href,
  admin_only: extra.admin_only ?? false,
  optional: extra.optional ?? false,
})

const SCHEDULES = '/monitoring/schedules'

/** Finished, so the first-visit wizard stays closed; only ever says whether a key is set. */
export const MONITORING_SETUP: MonitoringSetup = {
  finished: true,
  steps: [
    {
      id: 'watch',
      title: 'Choose what to watch',
      text: 'Monitoring looks at the apps, repos and servers you add to SecFlash.',
      done: true,
      items: [
        item('apps', 'Apps', '3 apps', '/apps'),
        item('repos', 'Repos', '2 repos connected', '/apps', { optional: true }),
        item('servers', 'Servers', '1 server', '/servers', { optional: true }),
      ],
    },
    {
      id: 'sources',
      title: 'Connect what it reads',
      text: 'These let SecFlash see new commits, this box and your hosting accounts.',
      done: true,
      items: [
        item('github', 'GitHub token, to watch repos', 'Connected', '?integrations=github', {
          admin_only: true,
        }),
        item(
          'inside_checks',
          'Inside checks on this box',
          'Reading this box',
          `/servers/${SERVER_ID}`,
          {
            admin_only: true,
          },
        ),
        item('hosting', 'Hosting accounts', 'Hetzner Cloud, Cloudflare', '?integrations=cloud', {
          admin_only: true,
          optional: true,
        }),
      ],
    },
    {
      id: 'timers',
      title: 'Check the timers',
      text: 'How often each check runs. The defaults are fine to start with.',
      done: true,
      items: [
        item('threat_sync', 'Threat matching', 'Every hour', SCHEDULES, { admin_only: true }),
        item('commit_check', 'New commit check', 'Every 10 minutes', SCHEDULES, {
          admin_only: true,
        }),
      ],
    },
    {
      id: 'alerts',
      title: 'Choose where alerts go',
      text: 'So you hear about a new threat or a site going down without opening SecFlash.',
      done: true,
      items: [
        item('alert_channels', 'Alert channels', 'Email, ntfy', '?integrations=channels', {
          admin_only: true,
        }),
      ],
    },
  ],
}

const HOUR = 60
const DAY = 24 * HOUR

function words(minutes: number): string {
  if (minutes === 0) return 'off'
  for (const [size, name] of [
    [DAY, 'day'],
    [HOUR, 'hour'],
  ] as const) {
    if (minutes % size === 0) {
      const n = minutes / size
      return n === 1 ? `every ${name}` : `every ${n} ${name}s`
    }
  }
  return minutes === 1 ? 'every minute' : `every ${minutes} minutes`
}

const options = (choices: number[], off: boolean) => [
  ...choices.map((minutes) => ({ minutes, label: words(minutes) })),
  ...(off ? [{ minutes: 0, label: 'off' }] : []),
]

function check(
  key: string,
  group: ScheduleCheck['group'],
  label: string,
  what: string,
  minutes: number,
  floor: number,
  top: number,
  choices: number[],
  off_note: string,
  lastHoursAgo: number,
): ScheduleCheck {
  return {
    key,
    group,
    label,
    what,
    minutes,
    default_minutes: minutes,
    min_minutes: floor,
    max_minutes: top,
    can_turn_off: Boolean(off_note),
    off_note,
    every: words(minutes),
    last_at: ago(lastHoursAgo),
    next_at: ahead(minutes / HOUR - lastHoursAgo),
    note: '',
    options: options(choices, Boolean(off_note)),
  }
}

const hosting = (provider: string, name: string, lastHoursAgo: number) =>
  check(
    `cloud_${provider}`,
    'hosting',
    name,
    `Read-only check of your ${name} account.`,
    DAY,
    HOUR,
    7 * DAY,
    [HOUR, 6 * HOUR, 12 * HOUR, DAY, 3 * DAY, 7 * DAY],
    `Nothing will check ${name} until you run it yourself on the Cloud page.`,
    lastHoursAgo,
  )

const UPTIME_CHOICES = [0, 1, 2, 5, 10, 15, 30] // 0: every 30 seconds

function uptimeRow(id: number): ScheduleUptime {
  const app = appBase(id)
  return {
    kind: 'app',
    id,
    name: app.name,
    host: app.host ?? '',
    minutes: 1,
    default_minutes: 1,
    min_minutes: 0,
    max_minutes: 30,
    every: words(1),
    note: '',
    href: `/apps/${id}/uptime`,
    options: UPTIME_CHOICES.map((m) => ({ minutes: m, label: m === 0 ? 'every 30 seconds' : words(m) })),
  }
}

const MANUAL_WHY =
  'Sends real attacks or heavy traffic, so a person starts it each time. It can’t be scheduled.'

export const scheduleBoard = (): ScheduleBoard => ({
  checks: [
    check(
      'health',
      'checks',
      'Machine health',
      'Memory, swap, load and disks of the box SecFlash runs on.',
      1,
      1,
      HOUR,
      [1, 5, 10, 15, 30, HOUR],
      '',
      0.05,
    ),
    check(
      'host_watch',
      'checks',
      'Host watch',
      'Compares accounts, SSH keys, sudo rules, cron, systemd, PAM and listening ports of the box SecFlash runs on with the last look, and reads its new logins, CPU use, bytes sent and open connections.',
      1,
      1,
      HOUR,
      [1, 5, 10, 15, 30, HOUR],
      'Nothing will notice a new SSH key, account, cron job or listening port on this box between server audits, and nothing reads its logins.',
      0.03,
    ),
    check(
      'threats',
      'checks',
      'Threat matching',
      'New public advisories compared with what you run.',
      HOUR,
      15,
      DAY,
      [15, 30, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY],
      'Nothing will look for new holes in what you run. Reports still find known ones.',
      0.4,
    ),
    check(
      'drift',
      'checks',
      'App changes',
      'Compares each app’s DNS, certificate, security headers and scripts with the last look.',
      HOUR,
      HOUR,
      DAY,
      [HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY],
      'Nothing will notice a changed DNS record, certificate, header or script between reports.',
      0.2,
    ),
    check(
      'commit_poll',
      'checks',
      'Code scan commit check',
      'Asks GitHub for new commits on connected repos, and scans the code when one lands.',
      10,
      5,
      DAY,
      [5, 10, 30, HOUR, 6 * HOUR, DAY],
      'Nothing will look for new commits. Only a GitHub webhook or a person can start a code scan.',
      0.1,
    ),
    hosting('hetzner', 'Hetzner Cloud', 5),
    hosting('cloudflare', 'Cloudflare', 5),
  ],
  uptime: APP_BASES.map((a) => uptimeRow(a.id)),
  reports: [
    ...APP_BASES.map((a) => ({
      kind: 'app' as const,
      id: a.id,
      name: a.name,
      every: 'weekly',
      last_at: finishedAt(planOf(a.id, 'r0')),
      next_at: ahead(168 - planOf(a.id, 'r0').hours),
      note: '',
      href: `/apps/${a.id}/settings`,
    })),
    {
      kind: 'server' as const,
      id: SERVER_ID,
      name: SERVER_NAME,
      every: 'weekly',
      last_at: ago(20),
      next_at: ahead(148),
      note: '',
      href: `/servers/${SERVER_ID}`,
    },
  ],
  digest: { every: 'weekly, Monday at 08:00', next_at: ahead(60), href: '/settings/notifications' },
  follow_ups: [
    {
      key: 'test',
      name: 'Test alert',
      every: 'every 30 days',
      last_at: ago(24 * 9),
      next_at: ahead(24 * 21),
      href: '/alerts',
    },
    {
      key: 'repeat',
      name: 'Unopened critical alert, sent again',
      every: 'after 4 hours, then 8 and 16',
      last_at: null,
      next_at: null,
      href: '/settings/notifications',
    },
    {
      key: 'reminder',
      name: 'Reminder for an open critical issue',
      every: 'every 5 days it stays open',
      last_at: null,
      next_at: null,
      href: '/alerts',
    },
  ],
  manual: [
    { kind: 'zap_full', label: 'Deep scan (ZAP full, attack mode)', why: MANUAL_WHY },
    { kind: 'load_test', label: 'Load test (Locust)', why: MANUAL_WHY },
    { kind: 'api_test', label: 'API testing (Schemathesis)', why: MANUAL_WHY },
    { kind: 'kev_check', label: 'Known-exploited holes (Nuclei)', why: MANUAL_WHY },
  ],
  quiet_hours:
    'Quiet hours only hold back alerts, per channel under Settings, Notifications. Checks keep running on these timers.',
})
