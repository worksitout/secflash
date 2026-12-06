// Threats: real, published advisories matched against what Harbor Goods runs. Each advisory's id,
// summary, fixed version, EPSS score and CISA listing were read from OSV, FIRST and CISA for this
// file (2026-11-07). The versions Harbor runs are made up. "Exploited" is set only for advisories on
// CISA's known-exploited list: Next.js's CVE-2025-29927 has a high EPSS but isn't on it. The page
// lists them by package, each package's advisories behind its row (demo/fixtures/threat-packages),
// like the API. lodash's second advisory has no EPSS here: it wasn't read.
// Uses: api/types, lib/issueCodes, demo/fixtures (threat-packages, time, world).
// Used by: demo/routes.
import type { Threat, ThreatMatch, ThreatSummary } from '@/api/types'
import { codeInfo } from '@/lib/issueCodes'
import { packageCounts } from './threat-packages'
import { ago, daysAgo } from './time'
import { API, appBase, DOCS, SERVER_ID, SERVER_NAME, SHOP } from './world'

type Draft = Omit<
  Threat,
  | 'id'
  | 'code'
  | 'why'
  | 'link'
  | 'exposed_since'
  | 'no_fix'
  | 'fixed_at'
  | 'summary'
  | 'kind_title'
>

const LINK = 'https://osv.dev/vulnerability/'
const STATE_RANK: Record<string, number> = { affects: 0, may_affect: 1, fixed: 2, watching: 3 }

function appMatch(
  app: number,
  source: 'app_sbom' | 'app_frontend',
  name: string,
  version: string,
  fixed: string,
  days: number,
  exposure = 'shipped',
  fix = source === 'app_sbom'
    ? `npm install ${name}@${fixed}`
    : `Update ${name} to ${fixed} or later in your bundle or the tag that loads it.`,
): ThreatMatch {
  return {
    source_type: source,
    source_id: app,
    source_name: appBase(app).name,
    href: `/apps/${app}/overview`,
    ecosystem: 'npm',
    name,
    version,
    exposure,
    state: 'affects',
    fixed_version: fixed,
    fix,
    first_seen_at: daysAgo(days),
    fixed_at: null,
  }
}

const closed = (m: ThreatMatch, took: number): ThreatMatch => ({
  ...m,
  state: 'fixed',
  fixed_at: daysAgo(took),
})

const serverMatch = (
  name: string,
  version: string,
  fixed: string,
  state: string,
  fix: string,
): ThreatMatch => ({
  source_type: 'server_package',
  source_id: SERVER_ID,
  source_name: SERVER_NAME,
  href: `/servers/${SERVER_ID}`,
  ecosystem: 'Ubuntu:24.04:LTS',
  name,
  version,
  exposure: 'server',
  state,
  fixed_version: fixed,
  fix,
  first_seen_at: daysAgo(34),
  fixed_at: null,
})

const DRAFTS: Draft[] = [
  {
    ref: 'GHSA-f82v-jwr5-mffw',
    kind: 'advisory',
    title: 'Authorization Bypass in Next.js Middleware',
    state: 'affects',
    severity: 'critical',
    exploited: false,
    exploited_on: null,
    epss_percent: 99.22,
    cves: ['CVE-2025-29927'],
    first_seen_at: ago(226),
    matches: [appMatch(SHOP, 'app_sbom', 'next', '14.2.20', '14.2.25', 9.4)],
  },
  {
    ref: 'GHSA-35jh-r3h4-6jhm',
    kind: 'advisory',
    title: 'Command Injection in lodash',
    state: 'affects',
    severity: 'high',
    exploited: false,
    exploited_on: null,
    epss_percent: 21.33,
    cves: ['CVE-2021-23337'],
    first_seen_at: daysAgo(64),
    matches: [appMatch(SHOP, 'app_sbom', 'lodash', '4.17.20', '4.17.21', 64)],
  },
  {
    ref: 'GHSA-29mw-wpgm-hmr9',
    kind: 'advisory',
    title: 'Regular Expression Denial of Service (ReDoS) in lodash',
    state: 'affects',
    severity: 'medium',
    exploited: false,
    exploited_on: null,
    epss_percent: null,
    cves: ['CVE-2020-28500'],
    first_seen_at: daysAgo(64),
    matches: [appMatch(SHOP, 'app_sbom', 'lodash', '4.17.20', '4.17.21', 64)],
  },
  {
    ref: 'GHSA-qwcr-r2fm-qrc7',
    kind: 'advisory',
    title: 'body-parser vulnerable to denial of service when url encoding is enabled',
    state: 'affects',
    severity: 'high',
    exploited: false,
    exploited_on: null,
    epss_percent: 0.82,
    cves: ['CVE-2024-45590'],
    first_seen_at: daysAgo(5),
    matches: [appMatch(API, 'app_sbom', 'body-parser', '1.20.1', '1.20.3', 5, 'server')],
  },
  {
    ref: 'GHSA-rv95-896h-c2vc',
    kind: 'advisory',
    title: 'Express.js Open Redirect in malformed URLs',
    state: 'affects',
    severity: 'medium',
    exploited: false,
    exploited_on: null,
    epss_percent: 0.79,
    cves: ['CVE-2024-29041'],
    first_seen_at: daysAgo(58),
    matches: [appMatch(API, 'app_sbom', 'express', '4.18.2', '4.19.2', 58, 'server')],
  },
  {
    ref: 'GHSA-gxr4-xjj5-5px2',
    kind: 'advisory',
    title: 'Potential XSS vulnerability in jQuery',
    state: 'affects',
    severity: 'medium',
    exploited: false,
    exploited_on: null,
    epss_percent: 99.22,
    cves: ['CVE-2020-11022'],
    first_seen_at: daysAgo(79),
    matches: [appMatch(DOCS, 'app_frontend', 'jquery', '3.4.1', '3.5.0', 79)],
  },
  {
    ref: 'UBUNTU-CVE-2024-6387',
    kind: 'advisory',
    title: 'regreSSHion: race condition in OpenSSH’s server (sshd)',
    state: 'affects',
    severity: 'high',
    exploited: false,
    exploited_on: null,
    epss_percent: 99.51,
    cves: ['CVE-2024-6387'],
    first_seen_at: daysAgo(34),
    matches: [
      serverMatch(
        'openssh-server',
        '1:9.6p1-3ubuntu13',
        '1:9.6p1-3ubuntu13.3',
        'affects',
        'sudo apt update && sudo apt upgrade',
      ),
    ],
  },
  {
    ref: 'CVE-2023-44487',
    kind: 'product',
    title: 'HTTP/2 Rapid Reset Attack Vulnerability',
    state: 'may_affect',
    severity: 'high',
    exploited: true,
    exploited_on: '2023-10-10',
    epss_percent: 100,
    cves: ['CVE-2023-44487'],
    first_seen_at: daysAgo(21),
    matches: [
      serverMatch(
        'nginx',
        '1.24.0',
        '',
        'may_affect',
        'Check which versions the advisory covers, and update nginx if yours is one.',
      ),
    ],
  },
  {
    ref: 'GHSA-jfh8-c2jp-5v3q',
    kind: 'advisory',
    title: 'Remote code injection in Log4j',
    state: 'watching',
    severity: 'critical',
    exploited: true,
    exploited_on: '2021-12-10',
    epss_percent: 100,
    cves: ['CVE-2021-44228'],
    first_seen_at: daysAgo(40),
    matches: [],
  },
  {
    ref: 'CVE-2024-4577',
    kind: 'advisory',
    title: 'Argument Injection in PHP-CGI',
    state: 'watching',
    severity: 'critical',
    exploited: true,
    exploited_on: '2024-06-12',
    epss_percent: 99.99,
    cves: ['CVE-2024-4577'],
    first_seen_at: daysAgo(26),
    matches: [],
  },
  {
    ref: 'GHSA-c2qf-rxjj-qqgw',
    kind: 'advisory',
    title: 'semver vulnerable to Regular Expression Denial of Service',
    state: 'fixed',
    severity: 'high',
    exploited: false,
    exploited_on: null,
    epss_percent: 2.76,
    cves: ['CVE-2022-25883'],
    first_seen_at: daysAgo(70),
    matches: [closed(appMatch(SHOP, 'app_sbom', 'semver', '7.5.1', '7.5.2', 70, 'dev'), 4)],
  },
  {
    ref: 'GHSA-3xgq-45jj-v275',
    kind: 'advisory',
    title: 'Regular Expression Denial of Service (ReDoS) in cross-spawn',
    state: 'fixed',
    severity: 'high',
    exploited: false,
    exploited_on: null,
    epss_percent: 0.87,
    cves: ['CVE-2024-21538'],
    first_seen_at: daysAgo(52),
    matches: [closed(appMatch(API, 'app_sbom', 'cross-spawn', '7.0.3', '7.0.5', 52, 'dev'), 6)],
  },
  {
    ref: 'GHSA-72xf-g2v4-qvf3',
    kind: 'advisory',
    title: 'tough-cookie Prototype Pollution vulnerability',
    state: 'fixed',
    severity: 'medium',
    exploited: false,
    exploited_on: null,
    epss_percent: 2.63,
    cves: ['CVE-2023-26136'],
    first_seen_at: daysAgo(44),
    matches: [closed(appMatch(API, 'app_sbom', 'tough-cookie', '4.1.2', '4.1.3', 44, 'dev'), 16)],
  },
]

function codeFor(t: Draft): string {
  if (t.kind === 'product') return 'SF-THR-301'
  if (!t.matches.length) return 'SF-THR-401'
  const types = t.matches.map((m) => m.source_type)
  if (types.includes('app_sbom')) return 'SF-THR-101'
  return types.includes('app_frontend') ? 'SF-THR-102' : 'SF-THR-103'
}

const THREATS: Threat[] = DRAFTS.map((t, i) => {
  const code = codeFor(t)
  const open = t.matches.filter((m) => m.state !== 'fixed')
  const fixedAt = t.matches.flatMap((m) => (m.fixed_at ? [m.fixed_at] : [])).sort()
  return {
    ...t,
    id: i + 1,
    code,
    summary: t.title,
    kind_title: codeInfo(code)?.name ?? '',
    why: codeInfo(code)?.why ?? '',
    link: `${LINK}${t.ref}`,
    no_fix: open.length > 0 && !open.some((m) => m.fixed_version),
    exposed_since: open.length ? open[0].first_seen_at : null,
    fixed_at: fixedAt[fixedAt.length - 1] ?? null,
  }
})

/** A threat's matches in one project: its apps' and the server's, which has no project. With one
 * app, that app's matches only. */
function inProject(t: Threat, project: string | null, app: string | null): Threat | null {
  if (!project && !app) return t
  const matches = t.matches.filter((m) =>
    m.source_type === 'server_package'
      ? !app
      : (!project || String(appBase(m.source_id).project_id) === project) &&
        (!app || String(m.source_id) === app),
  )
  if (t.matches.length && !matches.length) return null
  return { ...t, matches }
}

/** The threats one project or one app sees (all of them without either). */
export const scoped = (project: string | null, app: string | null = null) =>
  THREATS.flatMap((t) => {
    const hit = inProject(t, project, app)
    return hit ? [hit] : []
  })

export function threatList(q: URLSearchParams) {
  const states = q.getAll('state')
  const rows = scoped(q.get('project_id'), q.get('app_id'))
    .filter((t) => !states.length || states.includes(t.state))
    .sort((a, b) => STATE_RANK[a.state] - STATE_RANK[b.state] || a.id - b.id)
  const offset = Number(q.get('offset') ?? 0)
  return {
    total: rows.length,
    offset,
    items: rows.slice(offset, offset + Number(q.get('limit') ?? 200)),
  }
}

export function threatSummary(q: URLSearchParams): ThreatSummary {
  const rows = scoped(q.get('project_id'), q.get('app_id'))
  const count = (state: string) => rows.filter((t) => t.state === state).length
  const open = rows.filter((t) => t.state === 'affects' || t.state === 'may_affect')
  const checked = ago(0.4)
  return {
    affects: count('affects'),
    may_affect: count('may_affect'),
    watching: count('watching'),
    fixed: count('fixed'),
    exploited: open.filter((t) => t.exploited).length,
    no_fix: open.filter((t) => t.no_fix).length,
    packages: packageCounts(rows),
    inventory_items: 1183,
    sync_off: false,
    last_sync_at: checked,
    feeds: [
      ['kev', 'CISA known-exploited list'],
      ['epss', 'EPSS attack likelihood'],
      ['osv:npm', 'OSV npm'],
      ['osv:Ubuntu', 'OSV Ubuntu'],
    ].map(([name, label]) => ({
      name,
      label,
      status: 'ok',
      error: '',
      checked_at: checked,
      ok_at: checked,
      behind: false,
    })),
  }
}
