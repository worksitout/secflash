// The Inventory of the demo: each app's packages (real package names, made-up versions; the threats
// are the ones in demo/fixtures/threats), tech stack, domains, API endpoints and third parties, and
// the server's packages. Search, filters and paging work like the real API.
// Uses: api/hooks-inventory, lib/sbomText, demo/fixtures/world, demo/fixtures/inventoryExtras
// (the Routes and AI counts, package health).
// Used by: demo/routes, demo/fixtures/app-results.
import type { InventoryLists, PackagePage, PackageRow } from '@/api/hooks-inventory'
import type { SbomCounts } from '@/lib/sbomText'
import { extraCounts, HEALTH_AT, withHealth } from './inventoryExtras'
import { ago } from './time'
import { API, DOCS, DOMAIN, SERVER_HOST, SHOP } from './world'

const LINK = 'https://osv.dev/vulnerability/'
const CODE_PACKAGE = 'SF-THR-101'
const CODE_FRONTEND = 'SF-THR-102'
const CODE_SERVER = 'SF-THR-103'

type Threat = PackageRow['threats'][number]

const threat = (
  ref: string,
  code: string,
  severity: string,
  fixed: string,
  state = 'affects',
): Threat => ({
  ref,
  code,
  severity,
  exploited: false,
  state,
  fixed_version: fixed,
  link: `${LINK}${ref}`,
})

/** name, version, newest version, licence, direct or not, shipped or dev. */
type Line = [string, string, string, string, boolean, ('shipped' | 'dev')?]

/** Packages whose lockfile names no licence: the registry's answer for the newest version. */
const FROM_REGISTRY = new Set(['jsonwebtoken', 'cookie'])

const pack = ([
  name,
  version,
  latest,
  licence,
  direct,
  exposure = 'shipped',
]: Line): PackageRow => ({
  ecosystem: 'npm',
  name,
  version,
  latest,
  outdated: Boolean(latest) && latest !== version,
  exposure,
  direct,
  licence,
  licence_from_registry: FROM_REGISTRY.has(name),
  found_in: ['code'],
  threats: [],
})

const SHOP_LINES: Line[] = [
  ['next', '14.2.20', '15.1.6', 'MIT', true],
  ['lodash', '4.17.20', '4.17.21', 'MIT', false],
  ['react', '18.3.1', '18.3.1', 'MIT', true],
  ['react-dom', '18.3.1', '18.3.1', 'MIT', true],
  ['stripe', '14.21.0', '17.5.0', 'MIT', true],
  ['pg', '8.13.1', '8.13.1', 'MIT', true],
  ['zod', '3.24.1', '3.24.1', 'MIT', true],
  ['swr', '2.3.0', '2.3.0', 'MIT', true],
  ['clsx', '2.1.1', '2.1.1', 'MIT', true],
  ['date-fns', '3.6.0', '4.1.0', 'MIT', true],
  ['sharp', '0.33.5', '0.33.5', 'Apache-2.0', true],
  ['postcss', '8.4.49', '8.5.1', 'MIT', false],
  ['nanoid', '3.3.8', '5.0.9', 'MIT', false],
  ['picocolors', '1.1.1', '1.1.1', 'ISC', false],
  ['source-map-js', '1.2.1', '1.2.1', 'BSD-3-Clause', false],
  ['scheduler', '0.23.2', '0.25.0', 'MIT', false],
  ['loose-envify', '1.4.0', '1.4.0', 'MIT', false],
  ['js-tokens', '4.0.0', '9.0.1', 'MIT', false],
  ['busboy', '1.6.0', '1.6.0', 'MIT', false],
  ['streamsearch', '1.1.0', '1.1.0', 'MIT', false],
  ['styled-jsx', '5.1.6', '5.1.6', 'MIT', false],
  ['caniuse-lite', '1.0.30001692', '1.0.30001695', 'CC-BY-4.0', false],
  ['graceful-fs', '4.2.11', '4.2.11', 'ISC', false],
  ['tslib', '2.8.1', '2.8.1', '0BSD', false],
  ['pg-pool', '3.7.0', '3.7.0', 'MIT', false],
  ['pg-protocol', '1.7.0', '1.7.0', 'MIT', false],
  ['pg-types', '2.2.0', '4.0.2', 'MIT', false],
  ['pgpass', '1.0.5', '1.0.5', 'MIT', false],
  ['split2', '4.2.0', '4.2.0', 'ISC', false],
  ['xtend', '4.0.2', '4.0.2', 'MIT', false],
  ['qs', '6.13.1', '6.13.1', 'BSD-3-Clause', false],
  ['side-channel', '1.1.0', '1.1.0', 'MIT', false],
  ['es-errors', '1.3.0', '1.3.0', 'MIT', false],
  ['object-inspect', '1.13.3', '1.13.3', 'MIT', false],
  ['color', '4.2.3', '5.0.0', 'MIT', false],
  ['color-string', '1.9.1', '2.0.1', 'MIT', false],
  ['color-name', '1.1.4', '2.0.0', 'MIT', false],
  ['detect-libc', '2.0.3', '2.0.3', 'Apache-2.0', false],
  ['semver', '7.6.3', '7.6.3', 'ISC', false],
  ['simple-swizzle', '0.2.2', '0.2.2', 'MIT', false],
  ['is-arrayish', '0.3.2', '0.3.2', 'MIT', false],
  ['dequal', '2.0.3', '2.0.3', 'MIT', false],
  ['use-sync-external-store', '1.4.0', '1.4.0', 'MIT', false],
  ['typescript', '5.7.3', '5.7.3', 'Apache-2.0', true, 'dev'],
  ['eslint', '8.57.1', '9.19.0', 'MIT', true, 'dev'],
  ['eslint-config-next', '14.2.20', '15.1.6', 'MIT', true, 'dev'],
  ['tailwindcss', '3.4.17', '3.4.17', 'MIT', true, 'dev'],
  ['autoprefixer', '10.4.20', '10.4.20', 'MIT', true, 'dev'],
  ['vitest', '2.1.8', '3.0.4', 'MIT', true, 'dev'],
  ['@types/node', '22.10.7', '22.10.10', 'MIT', true, 'dev'],
  ['@types/react', '18.3.18', '19.0.8', 'MIT', true, 'dev'],
  ['@types/react-dom', '18.3.5', '19.0.3', 'MIT', true, 'dev'],
  ['@types/pg', '8.11.10', '8.11.11', 'MIT', true, 'dev'],
  ['prettier', '3.4.2', '3.4.2', 'MIT', true, 'dev'],
  ['vite', '5.4.11', '6.0.11', 'MIT', false, 'dev'],
  ['esbuild', '0.21.5', '0.24.2', 'MIT', false, 'dev'],
  ['rollup', '4.30.1', '4.31.0', 'MIT', false, 'dev'],
  ['acorn', '8.14.0', '8.14.0', 'MIT', false, 'dev'],
  ['ajv', '6.12.6', '8.17.1', 'MIT', false, 'dev'],
  ['chalk', '4.1.2', '5.4.1', 'MIT', false, 'dev'],
  ['debug', '4.4.0', '4.4.0', 'MIT', false, 'dev'],
  ['glob', '10.4.5', '11.0.1', 'ISC', false, 'dev'],
  ['minimatch', '9.0.5', '10.0.1', 'ISC', false, 'dev'],
  ['micromatch', '4.0.8', '4.0.8', 'MIT', false, 'dev'],
  ['fast-glob', '3.3.3', '3.3.3', 'MIT', false, 'dev'],
  ['globals', '14.0.0', '15.14.0', 'MIT', false, 'dev'],
]

const API_LINES: Line[] = [
  ['express', '4.18.2', '4.21.2', 'MIT', true],
  ['body-parser', '1.20.1', '1.20.3', 'MIT', false],
  ['helmet', '8.0.0', '8.0.0', 'MIT', true],
  ['cors', '2.8.5', '2.8.5', 'MIT', true],
  ['pg', '8.13.1', '8.13.1', 'MIT', true],
  ['zod', '3.24.1', '3.24.1', 'MIT', true],
  ['pino', '9.6.0', '9.6.0', 'MIT', true],
  ['jsonwebtoken', '9.0.2', '9.0.2', 'MIT', true],
  // A private package: no registry knows it, so neither its newest version nor its licence.
  ['@harbor/billing-client', '2.3.0', '', '', true],
  ['cookie', '0.7.2', '1.0.2', 'MIT', false],
  ['qs', '6.13.1', '6.13.1', 'BSD-3-Clause', false],
  ['debug', '2.6.9', '4.4.0', 'MIT', false],
  ['typescript', '5.7.3', '5.7.3', 'Apache-2.0', true, 'dev'],
  ['vitest', '2.1.8', '3.0.4', 'MIT', true, 'dev'],
  ['supertest', '7.0.0', '7.0.0', 'MIT', true, 'dev'],
]

function withThreats(lines: Line[], threats: Record<string, Threat>): PackageRow[] {
  const rows = lines.map(pack)
  for (const row of rows) {
    const found = threats[row.name]
    if (found) row.threats = [found]
  }
  return [...rows].sort((a, b) => Number(!a.threats.length) - Number(!b.threats.length))
}

const SHOP_ROWS = withThreats(SHOP_LINES, {
  next: threat('GHSA-f82v-jwr5-mffw', CODE_PACKAGE, 'critical', '14.2.25'),
  lodash: threat('GHSA-35jh-r3h4-6jhm', CODE_PACKAGE, 'high', '4.17.21'),
})

const API_ROWS = withThreats(API_LINES, {
  'body-parser': threat('GHSA-qwcr-r2fm-qrc7', CODE_PACKAGE, 'high', '1.20.3'),
  express: threat('GHSA-rv95-896h-c2vc', CODE_PACKAGE, 'medium', '4.19.2'),
})

const DOCS_ROWS: PackageRow[] = [
  {
    ...pack(['jquery', '3.4.1', '3.7.1', '', true]),
    direct: null,
    found_in: ['site'],
    threats: [threat('GHSA-gxr4-xjj5-5px2', CODE_FRONTEND, 'medium', '3.5.0')],
  },
  { ...pack(['bootstrap', '5.3.3', '5.3.3', '', true]), direct: null, found_in: ['site'] },
]

const ROWS: Record<number, PackageRow[]> = { [SHOP]: SHOP_ROWS, [DOCS]: DOCS_ROWS, [API]: API_ROWS }

/** What the code scan counted, for the report's SBOM line. */
export function sbomCounts(id: number): SbomCounts {
  const rows = ROWS[id] ?? []
  const named = rows.filter((r) => r.licence)
  const missing = rows.length - named.length
  return {
    packages: rows.length,
    licenses: new Set(named.map((r) => r.licence)).size,
    no_licence: missing ? { npm: missing } : {},
  }
}

const server = (name: string, version: string, found?: Threat): PackageRow => ({
  ecosystem: 'Ubuntu:24.04:LTS',
  name,
  version,
  latest: '',
  outdated: false,
  exposure: 'server',
  direct: null,
  licence: '',
  licence_from_registry: false,
  found_in: [],
  threats: found ? [found] : [],
})

const SERVER_ROWS: PackageRow[] = [
  server(
    'openssh-server',
    '1:9.6p1-3ubuntu13',
    threat('UBUNTU-CVE-2024-6387', CODE_SERVER, 'high', '1:9.6p1-3ubuntu13.3'),
  ),
  server('nginx', '1.24.0', threat('CVE-2023-44487', CODE_SERVER, 'high', '', 'may_affect')),
  ...[
    ['apt', '2.7.14build2'],
    ['bash', '5.2.21-2ubuntu4'],
    ['ca-certificates', '20240203'],
    ['containerd', '1.7.12-0ubuntu4'],
    ['coreutils', '9.4-3ubuntu6'],
    ['curl', '8.5.0-2ubuntu10.4'],
    ['dash', '0.5.12-6ubuntu5'],
    ['docker.io', '24.0.7-0ubuntu4'],
    ['fail2ban', '1.0.2-3ubuntu0.1'],
    ['git', '1:2.43.0-1ubuntu7.1'],
    ['gnupg', '2.4.4-2ubuntu17'],
    ['grep', '3.11-4build1'],
    ['gzip', '1.12-1ubuntu3'],
    ['iptables', '1.8.10-3ubuntu2'],
    ['libc6', '2.39-0ubuntu8.3'],
    ['libssl3t64', '3.0.13-0ubuntu3.4'],
    ['openssl', '3.0.13-0ubuntu3.4'],
    ['rsync', '3.2.7-1ubuntu1'],
    ['sudo', '1.9.15p5-3ubuntu5'],
    ['systemd', '255.4-1ubuntu8.4'],
    ['tar', '1.35+dfsg-3build1'],
    ['ufw', '0.36.2-6'],
    ['unattended-upgrades', '2.9.1+nmu4ubuntu1'],
    ['vim', '2:9.1.0016-1ubuntu7.3'],
    ['wget', '1.21.4-1ubuntu4.1'],
  ].map(([name, version]) => server(name, version)),
]

const NOT_READ: PackagePage['not_read'] = [
  {
    folder: 'services/mailer',
    packages: [
      { name: 'nodemailer', wanted: '^6.9.0', dev: false },
      { name: 'typescript', wanted: '~5.4.0', dev: true },
    ],
    packages_total: 2,
  },
  {
    folder: 'services/screenshots',
    packages: [{ name: 'puppeteer', wanted: '^22.0.0', dev: false }],
    packages_total: 1,
  },
]

function page(
  all: PackageRow[],
  q: URLSearchParams,
  code_scanned: boolean,
  not_read: PackagePage['not_read'],
  health = false,
): PackagePage {
  const rows = health ? all.map(withHealth) : all
  const low = (r: PackageRow) => (r.health?.score ?? 10) < 4
  const needle = (q.get('q') ?? '').trim().toLowerCase()
  const found = rows.filter((r) => r.name.toLowerCase().includes(needle))
  const chosen = q.get('filter') ?? 'all'
  const kept = found.filter(
    (r) =>
      chosen === 'all' ||
      (chosen === 'threat' && r.threats.length > 0) ||
      (chosen === 'outdated' && r.outdated) ||
      (chosen === 'dev' && r.exposure === 'dev') ||
      (chosen === 'low_health' && low(r)),
  )
  const limit = Number(q.get('limit') ?? 50)
  const offset = Number(q.get('offset') ?? 0)
  return {
    items: kept.slice(offset, offset + limit),
    total: kept.length,
    counts: {
      all: found.length,
      threat: found.filter((r) => r.threats.length).length,
      outdated: found.filter((r) => r.outdated).length,
      dev: found.filter((r) => r.exposure === 'dev').length,
      low_health: found.filter(low).length,
    },
    latest_ready: rows.some((r) => r.latest),
    code_scanned,
    not_read,
    health_ready: health,
    health_at: health ? HEALTH_AT : '',
  }
}

export const dependenciesOf = (id: number, q: URLSearchParams) =>
  page(ROWS[id] ?? SHOP_ROWS, q, id !== DOCS, id === SHOP ? NOT_READ : [], id === SHOP)

export const serverPackages = (q: URLSearchParams) => page(SERVER_ROWS, q, false, [])

const host = (name: string) => `${name}.${DOMAIN}`
const PACKAGES = 'Package list'
const HEADERS = 'Response headers'
const LOGS = 'Certificate logs'
const OWN = "This app's address"

const CERT = { what: 'SSL certificates', found: "Let's Encrypt", how: 'Certificate' }
const MAIL = { what: 'Email', found: 'Google Workspace', how: 'DNS records' }
const EDGE = {
  what: 'CDN and firewall',
  found: 'Cloudflare',
  how: 'Response headers and the firewall check',
}

const domain = (
  address: string,
  state: string,
  how: string,
  certificate = '',
  through = '',
  code = '',
  points_at = '',
  seen: { days: number; new?: boolean } = { days: 120 },
): InventoryLists['domains'][number] => ({
  address,
  state,
  certificate,
  points_at,
  through,
  how,
  code,
  first_seen: ago(seen.days * 24),
  new: seen.new ?? false,
})

const LISTS: Record<number, Omit<InventoryLists, 'dependencies' | 'routes' | 'ai'>> = {
  [SHOP]: {
    stack: [
      { what: 'Language', found: 'TypeScript', how: PACKAGES },
      {
        what: 'Framework',
        found: 'Next.js 14.2.20',
        how: "Package list and the site's JavaScript",
      },
      { what: 'Framework', found: 'React 18.3.1', how: PACKAGES },
      { what: 'Database', found: 'PostgreSQL', how: PACKAGES },
      { what: 'Payments', found: 'Stripe', how: PACKAGES },
      { what: 'Payments', found: 'Examplepay', how: 'Page scripts' },
      EDGE,
      { what: 'Web server', found: 'nginx', how: HEADERS },
      CERT,
      MAIL,
    ],
    domains: [
      domain(host('shop'), 'Live', OWN, '61 days left', 'Cloudflare', '', '203.0.113.80'),
      domain(`www.${DOMAIN}`, 'Live', LOGS, '', 'Cloudflare', '', '203.0.113.80'),
      domain(host('staging'), 'Live, looks like a test host', LOGS, '', '', '', SERVER_HOST),
      // Two names that appeared after the domain's first list: marked New, with a filter.
      domain(host('pay'), 'In certificate logs, not tested', LOGS, '', '', '', '', {
        days: 1,
        new: true,
      }),
      domain(host('beta'), 'No answer', LOGS, '', '', '', '', { days: 6, new: true }),
      domain(host('old'), 'No longer in DNS', LOGS),
      domain(
        host('assets'),
        "Points at a name that doesn't exist",
        LOGS,
        '',
        '',
        'SF-SEC-309',
        'harbor-assets.cdn.example',
      ),
    ],
    endpoints: [
      {
        method: 'GET',
        path: '/api/cart',
        access: 'Called while logged out',
        found_in: 'JavaScript and the page visit',
      },
      {
        method: 'GET',
        path: '/api/search',
        access: 'Called while logged out',
        found_in: 'JavaScript and the page visit',
      },
      {
        method: 'Route',
        path: '/admin',
        access: 'Private-looking, public in the code',
        found_in: 'JavaScript',
      },
      {
        method: 'Route',
        path: '/admin/refunds',
        access: 'Private-looking, public in the code',
        found_in: 'JavaScript',
      },
      { method: 'POST', path: '/api/cart/{x}', access: 'Not tested', found_in: 'JavaScript' },
      { method: 'POST', path: '/api/checkout', access: 'Not tested', found_in: 'JavaScript' },
      {
        method: 'Route',
        path: '/account/orders/{x}',
        access: 'Not tested',
        found_in: 'JavaScript',
      },
    ],
    third_parties: [
      {
        service: 'Google',
        what: 'Analytics',
        where: 'Every page',
        note: 'United States, outside the EU',
        how: 'Page visit: 14 requests',
        data: 'Page address with an ID, Visitor ID, Page address, IP address',
      },
      {
        service: 'Facebook',
        what: 'Social',
        where: 'Every page',
        note: 'United States, outside the EU',
        how: 'Page visit: 5 requests',
        data: 'Email address (hashed), Page address, IP address',
      },
      {
        service: 't.px-collect.example',
        what: 'Not known',
        where: 'Every page',
        note: 'Singapore, outside the EU',
        how: 'Page visit: 8 requests',
        data: 'Visitor ID, IP address',
      },
      {
        service: 'Example Metrics',
        what: 'Analytics',
        where: 'Every page',
        note: 'United States, outside the EU. Sets cookies before consent',
        how: 'Page visit: 10 requests',
        data: 'Its own cookie, Visitor ID, Page address, IP address',
      },
      {
        service: 'Example Chat',
        what: 'Customer support',
        where: '1 of 2 pages',
        note: 'Germany. New script',
        how: 'Page visit: 3 requests',
        data: 'IP address',
      },
      {
        service: 'Examplepay',
        what: 'Payments',
        where: '1 of 2 pages',
        note: 'Ireland',
        how: 'Page visit: 8 requests',
        data: 'IP address',
      },
    ],
  },
  [DOCS]: {
    stack: [EDGE, CERT, MAIL],
    domains: [domain(host('docs'), 'Live', OWN, '48 days left', 'Cloudflare')],
    endpoints: [
      { method: 'GET', path: '/search-index.json', access: 'Not tested', found_in: 'JavaScript' },
    ],
    third_parties: [
      {
        service: 'Harbor Video',
        what: 'Video',
        where: '1 of 2 pages',
        note: 'United States, outside the EU',
        how: 'Page visit: 4 requests',
        data: '',
      },
    ],
  },
  [API]: {
    stack: [
      { what: 'Language', found: 'TypeScript', how: PACKAGES },
      { what: 'Framework', found: 'Express 4.18.2', how: PACKAGES },
      { what: 'Database', found: 'PostgreSQL', how: PACKAGES },
      { what: 'Runs on', found: 'Express', how: HEADERS },
      CERT,
    ],
    domains: [domain(host('api'), 'Live', OWN, '61 days left')],
    endpoints: [
      {
        method: 'GET',
        path: '/openapi.json',
        access: 'Public',
        found_in: 'Public API file',
      },
    ],
    third_parties: [],
  },
}

export function inventoryOf(id: number): InventoryLists {
  return {
    dependencies: (ROWS[id] ?? SHOP_ROWS).length,
    ...(LISTS[id] ?? LISTS[SHOP]),
    ...extraCounts(id),
  }
}
