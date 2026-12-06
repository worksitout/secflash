// The alert feed and the per-channel rules: what fired on Harbor Goods, tied to real findings, with
// the filters and paging the Alerts page sends. Kinds and the fixed sentence are the API's own.
// ALERT_TOPICS is the grouped list on Alerts → What to alert on, as a new install has it.
// Uses: api/types, demo/fixtures (findings, time, world). Used by: demo/routes.
import type { Alert, AlertRules, AlertTopics } from '@/api/types'
import { seedById } from './findings'
import { ago } from './time'
import { API, APP_BASES, appBase, SERVER_NAME, SHOP } from './world'

export const ALERT_KINDS = [
  'app_down',
  'app_up',
  'ssl_expiring',
  'domain_expiring',
  'new_script',
  'new_leak',
  'issue_came_back',
  'new_critical',
  'issue_worse',
  'score_dropped',
  'server_new_issue',
  'server_health',
  'server_down',
  'server_up',
  'cloud_new_issue',
  'cloud_changed',
  'threat_affects_you',
  'app_changed',
  'detection',
  'mcp_approval',
  'github_sync_paused',
  'app_slow',
  'new_medium',
  'server_updates',
  'backup_stale',
  'image_update',
  'site_hijack',
  'heartbeat_missed',
  'heartbeat_back',
  'new_subdomain',
]

const SENT = { email: 'sent', ntfy: 'sent' }

function alert(
  id: number,
  hours: number,
  kind: string,
  app: number | null,
  title: string,
  message: string,
  extra: Partial<Alert> = {},
): Alert {
  return {
    id,
    at: ago(hours),
    app_id: app,
    app_name: app ? appBase(app).name : '',
    finding_id: null,
    kind,
    title,
    message,
    severity: null,
    seen_at: id % 3 === 0 ? ago(hours - 1) : null,
    repeats: 1,
    last_seen_at: null,
    delivery: SENT,
    looked_at: null,
    resends: 0,
    resent_at: null,
    ...extra,
  }
}

const about = (findingId: number): Partial<Alert> => ({
  finding_id: findingId,
  severity: seedById(findingId)?.severity ?? null,
})

const ALERTS: Alert[] = [
  alert(
    33,
    20,
    'new_subdomain',
    SHOP,
    'harborgoods.example: new subdomains',
    `pay.harborgoods.example: certificate issued ${ago(30).slice(0, 10)} by Let's Encrypt`,
    { severity: 'medium' },
  ),
  alert(
    32,
    2.5,
    'heartbeat_missed',
    null,
    'Nightly database backup: no ping on time',
    'A ping is expected every 1 day, with 1 hour of grace. The last one came 1 day ago.',
    { severity: 'critical' },
  ),
  // The same alert again within a day is one row with a count, not a new row each time.
  alert(
    31,
    2.2,
    'server_health',
    null,
    `${SERVER_NAME}: the kernel killed a process for lack of memory`,
    'More kills in the next day won’t alert again. See the biggest containers under Machine health.',
    { severity: 'medium', repeats: 6, last_seen_at: ago(0.3) },
  ),
  alert(
    30,
    6.7,
    'new_script',
    SHOP,
    'New third-party script on Harbor Shop',
    'cdn.examplechat.example now runs on the home page.',
    about(1020),
  ),
  alert(
    29,
    6.7,
    'issue_came_back',
    SHOP,
    'Issue came back on Harbor Shop',
    'Server version shown in headers',
    about(1006),
  ),
  alert(
    28,
    36,
    'new_critical',
    SHOP,
    'New critical issue on Harbor Shop',
    'API key in the git history',
    about(1052),
  ),
  alert(
    27,
    54.5,
    'new_critical',
    API,
    'New critical issue on Harbor API',
    'SQL Injection',
    about(3010),
  ),
  alert(
    26,
    74,
    'app_down',
    API,
    'Harbor API is down',
    'Checks failed for 3 minutes: connection timed out.',
    { severity: 'critical', delivery: { email: 'sent', ntfy: 'sent' } },
  ),
  alert(25, 73.9, 'app_up', API, 'Harbor API is back up', 'It was down for 3 minutes.', {
    severity: 'ok',
  }),
  alert(
    24,
    118,
    'threat_affects_you',
    API,
    'New threat affects Harbor API',
    'body-parser 1.20.1: GHSA-qwcr-r2fm-qrc7. Fixed in 1.20.3.',
  ),
  alert(23, 54.4, 'score_dropped', API, 'Harbor API: score dropped', 'Security 75 to 42'),
  alert(
    22,
    224,
    'threat_affects_you',
    SHOP,
    'New threat affects Harbor Shop',
    'next 14.2.20: GHSA-f82v-jwr5-mffw. Fixed in 14.2.25.',
    about(1050),
  ),
  alert(
    21,
    216,
    'app_down',
    SHOP,
    'Harbor Shop is down',
    'Checks failed for 18 minutes: 502 Bad Gateway.',
    { severity: 'critical' },
  ),
  alert(20, 215.7, 'app_up', SHOP, 'Harbor Shop is back up', 'It was down for 18 minutes.', {
    severity: 'ok',
  }),
  alert(
    19,
    20,
    'server_new_issue',
    null,
    `New issue on ${SERVER_NAME}`,
    'Reboot needed: a newer kernel is installed',
    { app_name: '' },
  ),
  alert(
    18,
    28,
    'cloud_new_issue',
    null,
    'New issue on Hetzner Cloud',
    'Firewall old-staging isn’t applied to any server',
    { app_name: '' },
  ),
]

/** GET /api/alerts, with the filters the page sends; newest first. */
export function alertList(q: URLSearchParams): Alert[] {
  const kinds = q.getAll('kind')
  const hits = ALERTS.filter((a) => {
    if (q.get('app_id') && String(a.app_id) !== q.get('app_id')) return false
    if (q.get('unseen') === 'true' && a.seen_at !== null) return false
    if (kinds.length && !kinds.includes(a.kind)) return false
    if (!q.get('project_id')) return true
    return a.app_id !== null && String(appBase(a.app_id).project_id) === q.get('project_id')
  })
  const offset = Number(q.get('offset') ?? 0)
  return hits.slice(offset, offset + Number(q.get('limit') ?? 25))
}

export const unseenCount = (q: URLSearchParams) => ({
  count: alertList(new URLSearchParams({ unseen: 'true', limit: '100', ...Object.fromEntries(q) }))
    .length,
})

const rule = {
  all_apps: true,
  app_ids: [],
  kinds: null,
  min_severity: null,
  quiet_start: null,
  quiet_end: null,
  quiet_tz: null,
  rate_minutes: 0,
  is_default: true,
  holding_until: null,
  holding_because: null,
}

const off = (channel: AlertRules['channels'][number]['channel']) => ({
  channel,
  connected: false,
  last_error: false,
  held: 0,
  rule,
})

export const ALERT_RULES: AlertRules = {
  time_zone: 'Europe/Amsterdam',
  always_now: ['app_down', 'server_down'],
  daily_cap: 10,
  daily_cap_text:
    'Each channel sends at most 10 alerts of one kind a day. The rest of that kind go out as one summary when the day ends.',
  always_now_text:
    'Site down, server down and critical detections (a new SSH key, an account with root’s user ID, changed sudo rules, a preloaded library, a root login from a new address, a login after many failed tries) and critical signs of a hijacked site (a form that sends passwords to another site, the address on a list of malware addresses, a defaced or phishing page) are always sent right away, even in quiet hours or over the rate limit.',
  kinds: ALERT_KINDS.map((kind) => ({ kind, on: true })),
  apps: APP_BASES.map((a) => ({ id: a.id, name: a.name })),
  channels: [
    {
      channel: 'email',
      connected: true,
      last_error: false,
      held: 0,
      rule: {
        ...rule,
        min_severity: 'medium',
        quiet_start: '22:00',
        quiet_end: '07:00',
        quiet_tz: 'Europe/Amsterdam',
        is_default: false,
      },
    },
    { channel: 'ntfy', connected: true, last_error: false, held: 0, rule },
    off('telegram'),
    off('webhook'),
    off('slack'),
    off('discord'),
    off('teams'),
    off('pagerduty'),
  ],
}

type Num = [key: string, value: number, low: number, high: number, before: string, after: string]
const topic = (id: string, label: string, on = true, n?: Num) => ({
  id,
  label,
  on,
  default_on: on,
  number: n
    ? { key: n[0], value: n[1], default: n[1], low: n[2], high: n[3], before: n[4], after: n[5] }
    : null,
})

export const ALERT_TOPICS: AlertTopics = {
  groups: [
    {
      id: 'uptime',
      label: 'Uptime',
      topics: [
        topic('app_down', 'App down'),
        topic('app_up', 'App back up'),
        topic('server_down', 'Server down'),
        topic('server_up', 'Server back up'),
        topic('heartbeat_missed', 'Heartbeat missed or failed'),
        topic('heartbeat_back', 'Heartbeat back'),
        topic('app_slow', 'App is slow', false, ['alert_slow_ms', 2000, 300, 9000, 'over', 'ms']),
      ],
    },
    {
      id: 'break_in',
      label: 'Keys and break-ins',
      topics: [
        topic('new_leak', 'Leaked key'),
        topic('detection', 'Detection on the box'),
        topic('site_hijack', 'Site looks hijacked or defaced'),
      ],
    },
    {
      id: 'issues',
      label: 'Issues',
      topics: [
        topic('new_critical', 'New critical issue'),
        topic('new_medium', 'New medium issue', false),
        topic('issue_worse', 'Issue got worse'),
        topic('issue_came_back', 'Issue came back'),
        topic('score_dropped', 'Score dropped', false),
      ],
    },
    {
      id: 'threats',
      label: 'Threats',
      topics: [
        topic('threat_exploited', 'Attacked in the wild and you run it'),
        topic('threat_critical', 'Critical hole in something you run'),
        topic('threat_other', 'New hole in a library you use', false),
        topic('threat_server', 'New hole in server software', false),
      ],
    },
    {
      id: 'server',
      label: 'Server',
      topics: [
        topic('server_disk', 'Disk filling up', true, [
          'alert_disk_pct',
          90,
          50,
          99,
          'at',
          '% full',
        ]),
        topic('server_memory', 'Memory running out', true, [
          'alert_memory_pct',
          90,
          50,
          99,
          'at',
          '% used',
        ]),
        topic('server_cpu', 'CPU load', false, [
          'alert_cpu_pct',
          90,
          50,
          99,
          'at',
          '% for 15 minutes',
        ]),
        topic('server_new_issue', 'New server issue', false),
        topic('updates_off', 'Automatic security updates turned off'),
        topic('updates_stale', 'Automatic updates stopped running'),
        topic('updates_waiting', 'Security updates waiting over 7 days'),
        topic('reboot_waiting', 'Reboot waiting over 7 days'),
        topic('backup_stale', 'Backup too old or missing'),
        topic('image_update', 'Newer container image'),
      ],
    },
    {
      id: 'expiry',
      label: 'Expiry',
      topics: [
        topic('ssl_expiring', 'Certificate problem', true, [
          'alert_cert_days',
          14,
          1,
          60,
          'within',
          'days',
        ]),
        topic('domain_expiring', 'Domain expiring', true, [
          'alert_domain_days',
          30,
          1,
          90,
          'within',
          'days',
        ]),
      ],
    },
    {
      id: 'changes',
      label: 'Changes',
      topics: [
        topic('new_script', 'New third-party script', false),
        topic('new_subdomain', 'New subdomain'),
        topic('app_changed', 'App changed', false),
        topic('cloud_changed', 'Hosting setting changed', false),
        topic('cloud_new_issue', 'New cloud issue', false),
      ],
    },
    {
      id: 'secflash',
      label: 'SecFlash itself',
      topics: [
        topic('mcp_approval', 'MCP approval waiting'),
        topic('github_sync_paused', 'GitHub issues or reviews paused'),
      ],
    },
  ],
}
