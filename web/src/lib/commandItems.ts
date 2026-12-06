// The places the Ctrl+K command bar can jump to: the main pages, the Monitoring pages, the
// Integrations pop-up (it opens on the page you are on), Settings sections, each app and its pages,
// and the docs pages. Pure data (no React), so it is easy to test; the bar adds the live lists
// (recent issues and reports) and the actions itself.
// `value` is what the bar's filter matches against (label plus extra words).
// An app is found by its host, or by its repo when it is repo-only (no website).
// Uses: api/types (App), lib/appPages, lib/mcpConnect, lib/monitoringPages, pages/docs/content
// (DOC_PAGES).
// Used by: CommandBar and its tests.
import type { App } from '@/api/types'
import { APP_PAGES, SECURITY_PAGE_SECTIONS, surfaceMapPath } from '@/lib/appPages'
import { MCP_TOKENS } from '@/lib/mcpConnect'
import { MONITORING_PAGES, MONITORING_SETUP, monitoringPath } from '@/lib/monitoringPages'
import { DOC_PAGES } from '@/pages/docs/content'

export interface NavCommand {
  id: string
  label: string
  /** A quiet second part, e.g. the app's name for one of its pages. */
  hint?: string
  value: string
  to: string
}

const MAIN: [string, string, string][] = [
  ['/', 'Home', 'dashboard start'],
  [
    '/project-settings',
    'Project settings',
    'projects groups clients products pinned rename colour delete new',
  ],
  ['/apps', 'Apps', 'sites websites'],
  ['/servers', 'Servers', 'hosts vps audit'],
  [
    '/protections',
    'Protections',
    'tools harden firewall backups cloudflare fail2ban crowdsec tailscale dependabot dmarc',
  ],
  [
    '/cloud',
    'Cloud',
    'hetzner cloudflare supabase vercel digitalocean netlify render fly railway firebase coolify neon stripe tailscale hosting firewall droplet',
  ],
  [
    '/monitoring',
    'Monitoring',
    'threats detections changes coverage attack mitre watch schedules timers setup wizard onboarding',
  ],
  ['/issues', 'Issues', 'findings problems'],
  ['/reports', 'Reports', 'scans history runs'],
  ['/alerts', 'Alerts', 'notifications'],
  ['/settings/mcp', 'MCP', 'claude ai assistant connect client approvals settings'],
  [MCP_TOKENS, 'MCP tokens', 'claude connections sign-ins revoke permissions danger zone'],
  ['/docs', 'Docs', 'documentation help'],
  [
    '/agent-prompts',
    'Agent prompts',
    'prompt library pen test chain fix packages compliance check as you write',
  ],
  // A search-only link: the pop-up opens on top of the page that is open.
  [
    '?integrations',
    'Integrations',
    'keys google github email webhook telegram ntfy slack discord teams matrix google chat pagerduty plane asana heartbeat',
  ],
]

const SETTINGS: [string, string, string][] = [
  ['account', 'Account', 'email password recovery codes two-factor'],
  ['general', 'General', 'backups data retention cleanup keep days forever'],
  ['users', 'Users', 'invite people'],
  ['trash', 'Trash', 'deleted restore recover'],
  ['notifications', 'Notifications', 'alerts alert rules channels quiet hours rate limit'],
  ['appearance', 'Appearance', 'theme dark light'],
  ['advanced', 'Advanced', 'image scans report pdf logo paper size metrics endpoint prometheus'],
  ['logs', 'Logs', 'activity history events'],
]

export function mainCommands(): NavCommand[] {
  return MAIN.map(([to, label, words]) => ({
    id: `page:${to}`,
    label,
    value: `${label} ${words}`,
    to,
  }))
}

export function monitoringCommands(): NavCommand[] {
  const pages = MONITORING_PAGES.map((p) => ({
    id: `monitoring:${p.id}`,
    label: p.label,
    hint: 'Monitoring',
    value: `monitoring ${p.label} ${p.subtitle} ${p.tabs.map((t) => t.label).join(' ')}`,
    to: monitoringPath(p.id),
  }))
  return [
    ...pages,
    {
      id: 'monitoring:setup',
      label: 'Setup steps',
      hint: 'Monitoring',
      value: 'monitoring Setup steps wizard what monitoring needs',
      to: MONITORING_SETUP,
    },
  ]
}

export function settingsCommands(): NavCommand[] {
  return SETTINGS.map(([id, label, words]) => ({
    id: `settings:${id}`,
    label,
    hint: 'Settings',
    value: `settings ${label} ${words}`,
    to: `/settings/${id}`,
  }))
}

export function appCommands(apps: App[]): NavCommand[] {
  return apps.map((a) => ({
    id: `app:${a.id}`,
    label: a.name,
    hint: a.host ?? a.repo ?? '',
    value: `${a.name} ${a.host ?? a.repo ?? ''} app`,
    to: `/apps/${a.id}/overview`,
  }))
}

/** One app's pages ("Shop: Speed"), as in its sidebar, then the Security sections that used to be
 * pages (Privacy and scripts, and Code when a repo is connected), which open at their anchor, then
 * the attack surface map of an app with a website. */
export function appPageCommands(app: App): NavCommand[] {
  const pages = APP_PAGES.map(([page, label]) => ({
    id: `app:${app.id}:${page}`,
    label,
    hint: app.name,
    value: `${app.name} ${app.host ?? app.repo ?? ''} ${label}`,
    to: `/apps/${app.id}/${page}`,
  }))
  const sections = SECURITY_PAGE_SECTIONS.filter(([id]) => id !== 'code' || app.repo).map(
    ([id, label]) => ({
      id: `app:${app.id}:security:${id}`,
      label,
      hint: `${app.name} · Security`,
      value: `${app.name} ${app.host ?? app.repo ?? ''} ${label} security`,
      to: `/apps/${app.id}/security#${id}`,
    }),
  )
  // The visitor data map sits inside Inventory → Third parties; an app without a website has none.
  const dataMap = app.host
    ? [
        {
          id: `app:${app.id}:data-map`,
          label: 'Visitor data map',
          hint: `${app.name} · Inventory`,
          value: `${app.name} ${app.host} Visitor data map third parties privacy consent trackers`,
          to: `/apps/${app.id}/inventory?tab=third-parties&view=map`,
        },
      ]
    : []
  const map = app.host
    ? [
        {
          id: `app:${app.id}:surface-map`,
          label: 'Attack surface map',
          hint: `${app.name} · Inventory`,
          value: `${app.name} ${app.host} Attack surface map domains subdomains names firewall ports`,
          to: surfaceMapPath(app.id),
        },
      ]
    : []
  return [...pages, ...sections, ...dataMap, ...map]
}

export function docCommands(): NavCommand[] {
  return DOC_PAGES.map((p) => ({
    id: `doc:${p.id}`,
    label: p.label,
    hint: 'Docs',
    value: `docs ${p.label} ${p.summary} ${p.keywords ?? ''}`,
    to: `/docs/${p.id}`,
  }))
}
