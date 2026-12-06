// The demo's route table: one entry per read the dashboard makes, each answering from
// demo/fixtures. Path values pick the app, report, issue or server; an id the demo doesn't know gets
// a sensible neighbour, since a route can't answer 404.
// Uses: demo/types, demo/fixtures. Used by: demo/answer, demo/install, tests.
import * as account from './fixtures/account'
import { ALERT_KINDS, ALERT_RULES, ALERT_TOPICS, alertList, unseenCount } from './fixtures/alerts'
import { ALERT_TEXTS } from './fixtures/alertTexts'
import { resultsOf } from './fixtures/app-results'
import {
  appList,
  appOut,
  appSummary,
  reExposure,
  speedPagesOf,
  testAccountsOf,
  trendsOf,
  uptimeOf,
} from './fixtures/apps'
import { CLOUD } from './fixtures/cloud'
import { cloudIssue, cloudOverview } from './fixtures/cloud-overview'
import { compareReports } from './fixtures/compare'
import { detections } from './fixtures/detections'
import { DMARC_MAILBOX, dmarcOf } from './fixtures/dmarc'
import { eventList, PEOPLE } from './fixtures/events'
import { issueDetail, issuePage } from './fixtures/findings'
import { heartbeatList } from './fixtures/heartbeats'
import { homeData } from './fixtures/home'
import { dataMapOf } from './fixtures/dataMap'
import { PEOPLE_BY_NAME } from './fixtures/team'
import { dependenciesOf, inventoryOf, serverPackages } from './fixtures/inventory'
import { aiOf, PACKAGE_HEALTH_SETTING, routesOf } from './fixtures/inventoryExtras'
import { malwareWatch } from './fixtures/malware'
import { surfaceMapOf } from './fixtures/surface-map'
import { timelineOf } from './fixtures/timeline'
import { uploadsOf } from './fixtures/uploads'
import { foldersOf, languagesOf, openIssuesOf, pathsOf } from './fixtures/visuals'
import * as mcp from './fixtures/mcp'
import {
  codeWatch,
  DRIFT_STATUS,
  MONITORING_SETUP,
  monitorFeed,
  monitorReviews,
  scheduleBoard,
} from './fixtures/monitoring'
import { protectionsPage } from './fixtures/protections-page'
import { repoScans } from './fixtures/repo-scan'
import { controlsById } from './fixtures/report-controls'
import { reportById } from './fixtures/reports'
import { scanDetail, scanList } from './fixtures/scans'
import { LATEST_AUDIT, protections, SERVER, serverUptime, serverWatch } from './fixtures/servers'
import * as settings from './fixtures/settings'
import { speedData } from './fixtures/speed'
import { packageAdvisories, threatPackages } from './fixtures/threat-packages'
import { scoped, threatList, threatSummary } from './fixtures/threats'
import { PROJECTS, USERS } from './fixtures/world'
import type { DemoRoutes } from './types'

const id = (value: string | undefined) => Number(value)

export const ROUTES: DemoRoutes = {
  // Account
  '/api/health': () => ({ status: 'ok' }),
  '/api/auth/setup': () => ({ needs_setup: false }),
  '/api/auth/me': () => account.ME,
  '/api/auth/users': () => USERS,
  '/api/auth/sessions': () => account.SESSIONS,
  '/api/auth/invites': () => account.INVITES,
  '/api/auth/account/digest': () => settings.MY_DIGEST,
  '/api/auth/account/email-method': () => ({ method: 'code' }),
  '/api/auth/oidc/public': () => account.OIDC_PUBLIC,
  '/api/auth/oidc/me': () => account.OIDC_ME,
  '/api/auth/oidc/settings': () => account.OIDC_SETTINGS,
  '/api/auth/oidc/links': () => [],

  // Home and apps
  '/api/home': (_, q) => ({ ...homeData(q) }),
  '/api/home/first-run': () => account.FIRST_RUN,
  '/api/home/reach': () => account.REACH,
  '/api/projects': () => PROJECTS,
  '/api/trash': () => settings.TRASH,
  '/api/pins': () => ({ app_ids: [] }),
  '/api/apps': (_, q) => appList(q),
  '/api/apps/{app_id}': ({ app_id }) => appOut(id(app_id)),
  '/api/apps/{app_id}/summary': ({ app_id }) => ({ ...appSummary(id(app_id)) }),
  '/api/apps/{app_id}/results': ({ app_id }) => resultsOf(id(app_id)),
  '/api/apps/{app_id}/re': ({ app_id }) => reExposure(id(app_id)),
  '/api/apps/{app_id}/speed': ({ app_id }) => ({ ...speedData(id(app_id)) }),
  '/api/apps/{app_id}/speed/pages': ({ app_id }) => speedPagesOf(id(app_id)),
  // Harbor Shop has both test accounts set, so its logged-in visit can be picked.
  '/api/apps/{app_id}/test-accounts': ({ app_id }) => testAccountsOf(id(app_id)),
  // DMARC reports: the three apps share harborgoods.example, so they share its reports.
  '/api/apps/{app_id}/dmarc': (_, q) => dmarcOf(Number(q.get('days') ?? 30)),
  '/api/apps/{app_id}/dmarc/mailbox': () => DMARC_MAILBOX,
  '/api/apps/{app_id}/uploads': ({ app_id }) => uploadsOf(id(app_id)),
  '/api/uploads/room': () => ({ fits: 'now', waits_for: null, reason: '' }),
  '/api/apps/{app_id}/trends': ({ app_id }, q) => ({
    ...trendsOf(id(app_id), Number(q.get('days') ?? 30)),
  }),
  '/api/apps/{app_id}/uptime': ({ app_id }, q) => ({
    ...uptimeOf(id(app_id), Number(q.get('days') ?? 30)),
  }),
  '/api/apps/{app_id}/deploy-hook': () => ({ set: false }),
  '/api/apps/{app_id}/inventory': ({ app_id }) => inventoryOf(id(app_id)),
  '/api/apps/{app_id}/inventory/data-map': ({ app_id }) => dataMapOf(id(app_id)),
  '/api/apps/{app_id}/inventory/dependencies': ({ app_id }, q) => dependenciesOf(id(app_id), q),
  '/api/apps/{app_id}/inventory/surface-map': ({ app_id }) => surfaceMapOf(id(app_id)),
  '/api/apps/{app_id}/inventory/routes': ({ app_id }) => routesOf(id(app_id)),
  '/api/apps/{app_id}/inventory/ai': ({ app_id }) => aiOf(id(app_id)),
  '/api/apps/{app_id}/timeline': ({ app_id }, q) => ({
    ...timelineOf(id(app_id), Number(q.get('days') ?? 30)),
  }),
  '/api/apps/{app_id}/visuals/paths': ({ app_id }, q) =>
    pathsOf(id(app_id), Number(q.get('limit') ?? 60)),
  '/api/apps/{app_id}/visuals/folders': ({ app_id }, q) =>
    foldersOf(id(app_id), q.get('path') ?? ''),
  '/api/apps/{app_id}/visuals/open-issues': ({ app_id }, q) =>
    openIssuesOf(id(app_id), q.get('since'), q.get('until')),
  '/api/apps/{app_id}/visuals/languages': ({ app_id }) => languagesOf(id(app_id)),

  // Reports and issues
  '/api/scans': (_, q) => scanList(q),
  '/api/scans/{scan_id}': ({ scan_id }) => scanDetail(id(scan_id)),
  '/api/reports/{scan_id}': ({ scan_id }) => ({ ...reportById(id(scan_id)) }),
  // No PDF exists in the demo: the menu shows both items, and picking one says it is a demo.
  '/api/reports/{scan_id}/pdf': () => [],
  '/api/reports/{scan_id}/controls': ({ scan_id }) => controlsById(id(scan_id)),
  '/api/reports/{scan_id}/compare/{other_id}': ({ scan_id, other_id }) => ({
    ...compareReports(id(scan_id), id(other_id)),
  }),
  '/api/issues': (_, q) => issuePage(q),
  '/api/issues/people': () => PEOPLE_BY_NAME,
  '/api/issues/{finding_id}': ({ finding_id }) =>
    cloudIssue(id(finding_id)) ?? issueDetail(id(finding_id)),

  // Monitoring
  '/api/monitoring/feed': (_, q) => monitorFeed(q),
  '/api/monitoring/code': (_, q) => codeWatch(q),
  '/api/monitoring/drift': () => DRIFT_STATUS,
  '/api/monitoring/reviews': (_, q) => monitorReviews(q),
  '/api/monitoring/setup': () => MONITORING_SETUP,
  '/api/detections': () => detections(),
  '/api/heartbeats': (_, q) => heartbeatList(q),
  '/api/schedules': () => scheduleBoard(),
  '/api/threats': (_, q) => threatList(q),
  '/api/threats/summary': (_, q) => threatSummary(q),
  '/api/threats/packages': (_, q) =>
    threatPackages(scoped(q.get('project_id'), q.get('app_id')), q),
  '/api/threats/packages/advisories': (_, q) =>
    packageAdvisories(scoped(q.get('project_id'), q.get('app_id')), q),

  // Servers and hosting
  '/api/servers': () => [SERVER],
  '/api/servers/{server_id}': () => SERVER,
  '/api/servers/{server_id}/audits/latest': () => LATEST_AUDIT,
  '/api/servers/{server_id}/inventory/packages': (_, q) => serverPackages(q),
  '/api/servers/{server_id}/protections': () => protections(),
  '/api/servers/{server_id}/uptime': () => serverUptime(),
  '/api/servers/{server_id}/watch': () => serverWatch(),
  '/api/servers/{server_id}/malware': () => malwareWatch(),
  '/api/protections': () => protectionsPage(),
  '/api/cloud': () => CLOUD.map((row) => ({ ...row })),
  '/api/cloud/overview': (_, q) => cloudOverview(q),
  '/api/cloud/repos': (_, q) => repoScans(q),

  // Alerts
  '/api/alerts': (_, q) => alertList(q),
  '/api/alerts/kinds': () => ALERT_KINDS,
  '/api/alerts/rules': () => ALERT_RULES,
  '/api/alerts/chain': () => settings.ALERT_CHAIN,
  '/api/alerts/topics': () => ALERT_TOPICS,
  '/api/alerts/texts': () => ALERT_TEXTS,
  '/api/alerts/unseen-count': (_, q) => unseenCount(q),

  // Settings
  '/api/settings': () => ({ ...settings.SETTINGS }),
  '/api/settings/retention': () => settings.RETENTION,
  '/api/settings/metrics': () => settings.METRICS,
  '/api/settings/image-scans': () => ({ deep: true }),
  '/api/settings/key-checks': () => ({ live: false }),
  '/api/settings/package-health': () => PACKAGE_HEALTH_SETTING,
  '/api/settings/backups': () => settings.BACKUPS,
  '/api/settings/pdf-branding': () => settings.PDF_BRANDING,
  '/api/install': () => settings.INSTALL,
  '/api/limits': () => settings.LIMITS,

  '/api/digest': () => settings.DIGEST,
  '/api/github/repos': () => settings.GITHUB_REPOS,
  '/api/repos': () => settings.HOST_REPOS,
  '/api/events': (_, q) => eventList(q),
  '/api/events/people': () => PEOPLE,

  // MCP
  '/api/mcp-tokens': () => mcp.MCP_TOKENS,
  '/api/mcp-tokens/catalogue': () => mcp.CATALOGUE,
  '/api/mcp-tokens/defaults': () => mcp.MCP_DEFAULTS,
  '/api/mcp-approvals': () => mcp.MCP_APPROVALS,
  '/api/mcp-oauth/requests/{request_id}': () => mcp.MCP_SIGN_IN,
  '/api/device/{user_code}': () => mcp.DEVICE_SIGN_IN,
  '/api/agent-prompts': () => mcp.AGENT_PROMPTS,
}
