// The signed-in admin and everything around the account: sessions, invites, the optional sign-in
// provider (not set up) and the finished first-run checklist.
// Uses: api/schema, demo/fixtures (time, world). Used by: demo/routes.
import type { components } from '@/api/schema'
import { ago, ahead, daysAgo } from './time'
import { ADMIN_EMAIL, USERS } from './world'

type Schemas = components['schemas']

export const ME = USERS[0]

export const SESSIONS: Schemas['SessionOut'][] = [
  {
    id: 8,
    browser: 'Firefox',
    os: 'Linux',
    ip: '203.0.113.71',
    created_at: ago(5),
    last_seen_at: ago(0.1),
    expires_at: ahead(24 * 13),
    current: true,
    via: '',
  },
  {
    id: 7,
    browser: 'Safari',
    os: 'macOS',
    ip: '203.0.113.88',
    created_at: daysAgo(3),
    last_seen_at: ago(40),
    expires_at: ahead(24 * 11),
    current: false,
    via: '',
  },
]

export const INVITES: Schemas['PendingInvite'][] = [
  {
    id: 3,
    is_admin: false,
    created_at: daysAgo(1),
    expires_at: ahead(24 * 6),
    expired: false,
    created_by_email: ADMIN_EMAIL,
  },
]

export const OIDC_PUBLIC: Schemas['ProviderPublic'] = {
  enabled: false,
  label: '',
  name: '',
}

export const OIDC_ME: Schemas['MyLink'] = {
  enabled: false,
  name: '',
  linked: false,
  linked_at: null,
  last_used_at: null,
}

export const OIDC_SETTINGS: Schemas['ProviderSettings'] = {
  issuer: '',
  client_id: '',
  client_secret_set: false,
  label: '',
  default_label: 'Sign in with your provider',
  redirect_uri: 'https://secflash.harborgoods.example/api/auth/oidc/callback',
  enabled: false,
  warning: '',
}

const step = (id: string, title: string, text: string, href: string, admin_only: boolean) => ({
  id,
  title,
  text,
  done: true,
  href,
  admin_only,
})

/** Done, so the checklist doesn't show on Home. */
export const FIRST_RUN: Schemas['FirstRun'] = {
  all_done: true,
  hidden: false,
  steps: [
    step(
      'google_key',
      'Add a Google key',
      'Speed tests and real-user speed data use Google’s PageSpeed Insights and CrUX APIs with your own free key.',
      '?integrations=google',
      true,
    ),
    step(
      'alert_channel',
      'Connect an alert channel',
      'Email, Slack, Discord, Teams, ntfy, Telegram or a webhook, so you hear when an app goes down or a new critical issue shows up.',
      '?integrations=channels',
      true,
    ),
    step(
      'heartbeat',
      'Set up the heartbeat',
      'SecFlash pings an outside service every few minutes; if the pings stop, that service tells you the server itself is down.',
      '?integrations=heartbeat',
      true,
    ),
    step(
      'first_app',
      'Add your first app',
      'Paste the address of a site or app you run.',
      '/apps',
      false,
    ),
    step(
      'first_report',
      'Run your first report',
      'Pick the checks with New report; the report fills in live while it runs.',
      '/reports',
      false,
    ),
  ],
}

const reach = (
  id: string,
  title: string,
  text: string,
  href: string,
  at: string | null = null,
): Schemas['ReachLine'] => ({
  id,
  title,
  state: 'ok',
  text,
  at,
  at_style: at ? 'date' : null,
  note: '',
  href,
})

/** Every line fine, so Home shows the one-line form of "Alert delivery". */
export const REACH: Schemas['Reach'] = {
  all_ok: true,
  headline: 'Alerts reach you, updates and backups are on.',
  lines: [
    reach('channel', 'Alert channel', 'Email and ntfy are connected.', '?integrations=channels'),
    reach('test', 'Test alert', 'Last one sent', '/alerts', '2026-11-03T09:12:00Z'),
    reach('updates', 'Automatic security updates', 'On', '/servers/1'),
    reach('backups', 'Backups', 'Last good backup', '/servers/1', '2026-11-16T02:00:00Z'),
    reach('unopened', 'Unopened critical alerts', 'None', '/alerts'),
    reach('site_watch', 'Site content watch', 'On', '/schedules'),
  ],
}
