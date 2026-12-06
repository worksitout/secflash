// Settings, Integrations and the digest. The API never returns a secret, only whether it is set, so
// no key exists anywhere in the demo.
// Uses: api/schema, api/types, demo/fixtures (time, world). Used by: demo/routes.
import type { components } from '@/api/schema'
import type { SettingsData } from '@/api/types'
import { ago, ahead, daysAgo } from './time'
import { ADMIN_EMAIL, DOMAIN } from './world'

type Schemas = components['schemas']

export const SETTINGS: SettingsData = {
  values: {
    smtp_provider: 'other',
    smtp_host: `mail.${DOMAIN}`,
    smtp_port: '587',
    smtp_security: 'starttls',
    smtp_user: `alerts@${DOMAIN}`,
    smtp_from: `alerts@${DOMAIN}`,
    alert_email_to: ADMIN_EMAIL,
  },
  secrets_set: {
    google_api_key: true,
    github_token: true,
    ntfy_url: true,
    smtp_password: true,
    heartbeat_url: true,
    hetzner_token: true,
    cloudflare_token: true,
  },
}

// A self-hosted install.
export const INSTALL: Schemas['InstallOut'] = { hosted: false }

// No metrics token: the endpoint is off, as on a new install.
export const METRICS: Schemas['MetricsOut'] = {
  enabled: false,
  prefix: null,
  created_at: null,
  url: 'https://secflash.harborgoods.example/api/metrics',
}

// No backup password is saved in the demo, so no backup file exists to download.
export const BACKUPS: Schemas['BackupsOut'] = {
  password_set: false,
  running: false,
  last_run: null,
  files: [],
}

export const RETENTION: Schemas['RetentionOut'] = {
  days: 90,
  default: 90,
  raw: [
    {
      table: 'check_results',
      label: 'Check results',
      what: 'What each check saw (headers, DNS records, raw tool output). The newest per app and check always stays, so every page keeps showing it.',
    },
    {
      table: 'jobs',
      label: 'Scan job details',
      what: 'Each finished job’s inputs and error log; the error keeps its first line, so an old report still says what failed. Jobs outside scans (alert sends, server audits) are removed.',
    },
    {
      table: 'server_audits',
      label: 'Server audit data',
      what: 'The raw data an audit collected. Each audit’s findings, and the newest audit per server in full, stay.',
    },

    { table: 'alerts', label: 'Read alerts', what: 'Alerts marked seen. Unread alerts stay.' },
    { table: 'events', label: 'Activity log', what: 'Log entries older than the window.' },
    {
      table: 'mcp_approvals',
      label: 'MCP approvals',
      what: 'Answered or expired Ask first requests, with their arguments and results.',
    },
    {
      table: 'app_changes',
      label: 'App changes',
      what: 'What the hourly look saw change on an app: DNS, certificate, headers and scripts.',
    },
    {
      table: 'cloud_changes',
      label: 'Hosting changes',
      what: 'What a hosting check saw change since the one before: firewall rules and settings.',
    },
    {
      table: 'detections',
      label: 'Detections',
      what: 'What the host watch saw change on the box. The baseline and what you marked as expected stay.',
    },
  ],
  kept: [
    'Findings and their history (when each was seen, fixed, ignored or reopened)',
    'Scans with their summaries and report scores',

    'Speed runs (the speed trend)',
    'Apps, servers, projects, users and settings',
  ],
  fixed: [
    'Expired login sessions: removed the next day',
    'Sign-in attempts: 30 days',
    'Unanswered MCP sign-ins: a day',
    'Sign-ins from the editor add-on and the secflash command: a day',
    'Unfinished sign-ins through your provider: a day',
    'Used and expired invite links: 30 days',
    'Cached scripts and HAR files: 7 days',
    'Report PDF files: a day',
    'Threats nothing of yours ever matched (Watching): 90 days',
  ],
  last_cleanup: { at: ago(9), days: 90, removed: { check_results: 118, events: 402, alerts: 12 } },
  max_days: null,
}

// A self-hosted install: no plan, nothing held back, so the Plan limits block stays hidden.
export const LIMITS: Schemas['LimitsOut'] = {
  limited: false,
  apps: null,
  reports_per_day: null,
  team_size: null,
  retention_days: null,
  attack_checks: true,
  upload_mb: 200,
  usage: { apps: 0, reports_today: 0, people: 0 },
}

/** Settings > Trash: one of each kind, waiting out its 30 days. */
export const TRASH: Schemas['TrashItemOut'][] = [
  {
    kind: 'app',
    id: 5,
    name: 'Harbor Landing',
    note: 'https://launch.harborgoods.example',
    deleted_at: daysAgo(3),
    deleted_by: 1,
    deleted_by_name: 'Alex',
    purge_at: daysAgo(-27),
  },
  {
    kind: 'report',
    id: 9,
    name: 'custom report #9',
    note: 'Harbor API',
    deleted_at: daysAgo(12),
    deleted_by: 2,
    deleted_by_name: 'Sam',
    purge_at: daysAgo(-18),
  },
  {
    kind: 'project',
    id: 3,
    name: 'Experiments',
    note: '',
    deleted_at: daysAgo(29),
    deleted_by: 1,
    deleted_by_name: 'Alex',
    purge_at: daysAgo(-1),
  },
]

/** Report PDFs: no name or logo set, so a PDF would show SecFlash's own name. */
export const PDF_BRANDING: Schemas['BrandingOut'] = { name: '', logo: null, paper: 'a4' }

export const DIGEST: Schemas['DigestOut'] = {
  enabled: true,
  day: 0,
  hour: 8,
  tz: 'Europe/Amsterdam',
  channels: ['email'],
  time_zone: 'Europe/Amsterdam',
  next_at: ahead(60),
  last_sent_at: ago(108),
  opted_in: 1,
  ready: { email: true, ntfy: true },
}

export const ALERT_CHAIN: Schemas['ChainOut'] = {
  test: {
    enabled: true,
    days: 30,
    day_choices: [7, 14, 30, 90],
    channels: ['email', 'ntfy'],
    next_at: ahead(24 * 21),
    last: { id: 9001, at: ago(24 * 9), failed: [] },
  },
  follow_up: {
    repeat_hours: 4,
    repeat_channel: null,
    reminder_days: 5,
    repeat_choices: [1, 4, 12, 24],
    repeat_max: 3,
    reminder_choices: [3, 5, 7, 14],
    reminder_max: 4,
    last_repeat_at: null,
    last_reminder_at: null,
  },
}

export const MY_DIGEST: Schemas['MyDigestOut'] = {
  opted_in: true,
  email_on: true,
  schedule: 'Mondays at 08:00',
  email: ADMIN_EMAIL,
  mail_ready: true,
}


// The repo pickers' list: one entry per repo host. The demo has GitHub connected, GitLab not.
export const HOST_REPOS = [
  {
    host: 'github',
    name: 'GitHub',
    connected: true,
    error: null,
    repos: [
      {
        host: 'github',
        full_name: 'harborgoods-example/shop',
        default_branch: 'main',
        private: true,
        homepage: `https://shop.${DOMAIN}`,
        empty: false,
      },
      {
        host: 'github',
        full_name: 'harborgoods-example/api',
        default_branch: 'main',
        private: true,
        homepage: `https://api.${DOMAIN}`,
        empty: false,
      },
    ],
  },
  { host: 'gitlab', name: 'GitLab', connected: false, error: null, repos: [] },
  { host: 'bitbucket', name: 'Bitbucket', connected: false, error: null, repos: [] },
]

export const GITHUB_REPOS = [
  {
    full_name: 'harborgoods-example/shop',
    default_branch: 'main',
    private: true,
    homepage: `https://shop.${DOMAIN}`,
  },
  {
    full_name: 'harborgoods-example/api',
    default_branch: 'main',
    private: true,
    homepage: `https://api.${DOMAIN}`,
  },
]
