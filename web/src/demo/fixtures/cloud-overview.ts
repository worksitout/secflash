// The Cloud page's four groups for Harbor Goods: what the code scans read in the shop's and the
// API's repos (workflows, a Cloudflare Worker's config, a vercel.json with three cron jobs,
// Dockerfiles, a compose file, three base images), and the heads of the hosting accounts and the one server, counted from the fixtures
// those pages already use. The advisories are real ones for Debian 12 packages; the one marked
// exploited (CVE-2023-4911) is on CISA's list. Issue ids start at 9001, apart from the seeds'.
// Uses: api (hooks-cloud, types), lib/issueCodes, demo/fixtures (cloud, findings, servers, time,
// world). Used by: demo/routes.
import type { BaseImage, CloudOverview, ImagePackage } from '@/api/hooks-cloud'
import type { Finding, FindingDetail } from '@/api/types'
import { codeInfo } from '@/lib/issueCodes'
import { CLOUD } from './cloud'
import { demoConfidence } from './confidence'
import { seedById, toFinding } from './findings'
import { LATEST_AUDIT, protections, SERVER } from './servers'
import { ago } from './time'
import { API, appBase, appName, SHOP } from './world'

const READ_AT = ago(47)
const TO_FIX = new Set(['critical', 'medium'])
const SHOP_REPO = 'harborgoods-example/shop'
const API_REPO = 'harborgoods-example/api'
const NVD = 'https://nvd.nist.gov/vuln/detail/'
const NO_REPO = 'No app has a repo connected.'

function issue(
  id: number,
  app: number,
  code: string,
  check_id: string,
  severity: 'critical' | 'medium' | 'info',
  title: string,
  location: string,
  summary: string,
  evidence: Record<string, unknown>,
): Finding {
  const info = codeInfo(code)
  return {
    id,
    app_id: app,
    app_name: appName(app),
    scan_id: null,
    source: 'code_scan',
    check_id,
    category: 'code',
    severity,
    title,
    location,
    summary,
    evidence,
    fix: info?.steps.join('\n') ?? '',
    ...demoConfidence(check_id, evidence),
    status: 'open',
    ignored_reason: '',
    first_seen: ago(47),
    last_seen: READ_AT,
    fixed_at: null,
    manual_fixed: false,
    assignee_id: null,
    assignee_name: '',
    snoozed_until: null,
    snooze_reason: '',
    github_issue: null,
    tracker_issue: null,
    code,
    owasp: info?.owasp ?? [],
    cwe: info?.cwe ?? [],
    nist: info?.nist ?? [],
  }
}

const WORKFLOWS: Finding[] = [
  issue(
    9001,
    SHOP,
    'SF-SEC-806',
    'code.workflow.unpinned-uses',
    'medium',
    'Action or tool not pinned in .github/workflows/deploy.yml:14 (3 places)',
    `${SHOP_REPO}/.github/workflows/deploy.yml#unpinned-uses`,
    'Action is not pinned to a hash. Found by zizmor (unpinned-uses) on lines 14, 22, 31.',
    { tool: 'zizmor', rule: 'unpinned-uses', file: '.github/workflows/deploy.yml', line: 14 },
  ),
  issue(
    9002,
    API,
    'SF-SEC-804',
    'code.workflow.excessive-permissions',
    'info',
    'Workflow has more access than it needs in .github/workflows/ci.yml:1',
    `${API_REPO}/.github/workflows/ci.yml#excessive-permissions`,
    'Overly broad permissions. Found by zizmor (excessive-permissions) on line 1.',
    { tool: 'zizmor', rule: 'excessive-permissions', file: '.github/workflows/ci.yml', line: 1 },
  ),
]

const HOSTING: Finding[] = [
  issue(
    9003,
    SHOP,
    'SF-CLD-802',
    'code.hosting.secret',
    'medium',
    'Key written into a hosting config file: edge/wrangler.toml',
    `${SHOP_REPO}/edge/wrangler.toml#secret`,
    'A key or password is written in as a value: IMAGE_SIGNING_KEY.',
    { file: 'edge/wrangler.toml', line: 9, lines: [9], places: 1, found: ['IMAGE_SIGNING_KEY'] },
  ),
]

const COMPOSE: Finding[] = [
  issue(
    9004,
    API,
    'SF-CLD-908',
    'code.compose.db_port',
    'medium',
    'Compose publishes a database port to every address: docker-compose.yml (2 places)',
    `${API_REPO}/docker-compose.yml#db_port`,
    'Published with no address in front of the port: service db: PostgreSQL on port 5432; ' +
      'service cache: Redis on port 6379.',
    {
      file: 'docker-compose.yml',
      line: 12,
      lines: [12, 21],
      places: 2,
      found: ['service db: PostgreSQL on port 5432', 'service cache: Redis on port 6379'],
    },
  ),
  issue(
    9005,
    API,
    'SF-CLD-909',
    'code.compose.no_memory_limit',
    'info',
    'Compose service has no memory limit: docker-compose.yml (3 places)',
    `${API_REPO}/docker-compose.yml#no_memory_limit`,
    'No mem_limit and no deploy.resources.limits.memory on: service api; service db; service cache.',
    {
      file: 'docker-compose.yml',
      line: 3,
      lines: [3, 9, 18],
      places: 3,
      found: ['service api', 'service db', 'service cache'],
    },
  ),
]

const hole = (
  id: string,
  severity: string,
  fixed_version: string,
  title: string,
  exploited = false,
) => ({ id, severity, title, fixed_version, link: `${NVD}${id}`, exploited })

function pkg(
  name: string,
  version: string,
  severity: string,
  top: ImagePackage['top'],
): ImagePackage {
  const fixes = [...new Set(top.map((h) => h.fixed_version))]
  return {
    name,
    version,
    kind: '',
    path: '',
    fixed_version: fixes.length === 1 ? fixes[0] : '',
    severity,
    advisories: top.length,
    exploited: top.filter((h) => h.exploited).length,
    top,
  }
}

const NODE_PACKAGES: ImagePackage[] = [
  pkg('libc6', '2.36-9+deb12u1', 'high', [
    hole('CVE-2023-4911', 'high', '2.36-9+deb12u3', 'glibc: buffer overflow in ld.so', true),
    hole('CVE-2024-2961', 'high', '2.36-9+deb12u6', 'glibc: out of bounds write in iconv'),
    hole('CVE-2024-33599', 'high', '2.36-9+deb12u7', 'glibc: stack overflow in nscd'),
  ]),
  pkg('libexpat1', '2.5.0-1', 'critical', [
    hole(
      'CVE-2024-45490',
      'critical',
      '2.5.0-1+deb12u1',
      'expat: negative length in XML_ParseBuffer',
    ),
    hole('CVE-2024-45491', 'critical', '2.5.0-1+deb12u1', 'expat: integer overflow in dtdCopy'),
    hole(
      'CVE-2024-45492',
      'critical',
      '2.5.0-1+deb12u1',
      'expat: integer overflow in nextScaffoldPart',
    ),
  ]),
  pkg('git', '1:2.39.2-1.1', 'critical', [
    hole('CVE-2024-32002', 'critical', '1:2.39.5-0+deb12u1', 'git: code runs while cloning a repo'),
    hole('CVE-2024-32004', 'high', '1:2.39.5-0+deb12u1', 'git: code runs from a local clone'),
    hole('CVE-2024-32465', 'high', '1:2.39.5-0+deb12u1', 'git: hooks run from an archive'),
  ]),
  pkg('libkrb5-3', '1.20.1-2+deb12u1', 'critical', [
    hole(
      'CVE-2024-37371',
      'critical',
      '1.20.1-2+deb12u2',
      'krb5: invalid memory read in GSS tokens',
    ),
    hole('CVE-2024-37370', 'high', '1.20.1-2+deb12u2', 'krb5: GSS token can be cut short'),
  ]),
  pkg('libssl3', '3.0.11-1~deb12u2', 'critical', [
    hole(
      'CVE-2024-5535',
      'critical',
      '3.0.14-1~deb12u1',
      'openssl: buffer overread in SSL_select_next_proto',
    ),
    hole(
      'CVE-2024-4741',
      'high',
      '3.0.14-1~deb12u1',
      'openssl: use after free in SSL_free_buffers',
    ),
  ]),
  pkg('libcurl4', '7.88.1-10+deb12u5', 'high', [
    hole('CVE-2024-2398', 'high', '7.88.1-10+deb12u6', 'curl: HTTP/2 push headers memory leak'),
  ]),
  pkg('openssh-client', '1:9.2p1-2+deb12u2', 'high', [
    hole(
      'CVE-2024-6387',
      'high',
      '1:9.2p1-2+deb12u3',
      'openssh: race condition in the signal handler',
    ),
  ]),
  pkg('libgnutls30', '3.7.9-2+deb12u2', 'medium', [
    hole('CVE-2024-28834', 'medium', '3.7.9-2+deb12u3', 'gnutls: timing side channel in ECDSA'),
    hole(
      'CVE-2024-28835',
      'medium',
      '3.7.9-2+deb12u3',
      'gnutls: crash when checking a certificate chain',
    ),
  ]),
  pkg('libnghttp2-14', '1.52.0-1+deb12u1', 'medium', [
    hole('CVE-2024-28182', 'medium', '1.52.0-1+deb12u2', 'nghttp2: endless CONTINUATION frames'),
  ]),
]

const PYTHON_PACKAGES: ImagePackage[] = [
  pkg('libssl3', '3.0.13-1~deb12u1', 'high', [
    hole(
      'CVE-2024-4741',
      'high',
      '3.0.14-1~deb12u1',
      'openssl: use after free in SSL_free_buffers',
    ),
    hole(
      'CVE-2024-6119',
      'high',
      '3.0.14-1~deb12u2',
      'openssl: crash when comparing certificate names',
    ),
  ]),
  pkg('libkrb5-3', '1.20.1-2+deb12u1', 'high', [
    hole('CVE-2024-37370', 'high', '1.20.1-2+deb12u2', 'krb5: GSS token can be cut short'),
  ]),
  pkg('libgnutls30', '3.7.9-2+deb12u2', 'medium', [
    hole('CVE-2024-28834', 'medium', '3.7.9-2+deb12u3', 'gnutls: timing side channel in ECDSA'),
  ]),
]

function scanned(
  app: number,
  image: string,
  file: string,
  stage: string,
  top: ImagePackage[],
  issue_id: number,
  // Newer tags read too: [image, operating system, holes, packages], the fewest holes first.
  newer: [string, string, number, number][] = [],
): BaseImage {
  const holes = top.flatMap((p) => p.top)
  const counts = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const h of holes) counts[h.severity as keyof typeof counts] += 1
  const worst = (['critical', 'high', 'medium', 'low'] as const).find((s) => counts[s]) ?? ''
  return {
    app_id: app,
    app_name: appName(app),
    image,
    file,
    line: 1,
    stage,
    state: 'scanned',
    reason: '',
    os: 'debian 12.5',
    end_of_life: false,
    packages: top.length,
    advisories: holes.length,
    exploited: holes.filter((h) => h.exploited).length,
    severity: worst,
    counts,
    top,
    newer: newer.map(([tag, os, advisories, packages]) => ({
      image: tag,
      os,
      advisories,
      packages,
      fewer: holes.length - advisories,
      exploited: 0,
    })),
    issue_id,
  }
}

const IMAGES: BaseImage[] = [
  scanned(SHOP, 'node:20-bookworm', 'Dockerfile', 'final stage', NODE_PACKAGES, 9006, [
    ['node:24-bookworm', 'debian 12.12', 3, 2],
    ['node:20-trixie', 'debian 13.1', 6, 4],
  ]),
  scanned(
    API,
    'python:3.12-slim-bookworm',
    'Dockerfile',
    'final stage, built on stage base',
    PYTHON_PACKAGES,
    9007,
  ),
  {
    app_id: API,
    app_name: appName(API),
    image: 'registry.harborgoods.example/jobs-base:4',
    file: 'jobs/Dockerfile',
    line: 1,
    stage: 'final stage',
    state: 'refused',
    reason: 'It isn’t on a public registry SecFlash reads.',
    os: '',
    end_of_life: false,
    packages: 0,
    advisories: 0,
    exploited: 0,
    severity: '',
    counts: {},
    top: [],
    newer: [],
    issue_id: null,
  },
]

function imageIssue(image: BaseImage, repo: string, severity: 'critical' | 'medium'): Finding {
  const n = image.packages
  return issue(
    image.issue_id ?? 0,
    image.app_id,
    'SF-CLD-911',
    'code.image.holes',
    severity,
    `${image.image}: ${n} packages with known holes (${image.file})`,
    `${repo}/${image.file}#base-image`,
    `The ${image.stage} of ${image.file} is built on ${image.image} (${image.os}). It ships ` +
      `${image.advisories} holes that already have a fix, in ${n} packages.`,
    {
      file: image.file,
      line: 1,
      image: image.image,
      os: image.os,
      packages: n,
      advisories: image.advisories,
      counts: image.counts,
      known_exploited: image.exploited,
      ...(image.newer.length
        ? { newer: image.newer.map((t) => ({ image: t.image, advisories: t.advisories, fewer: t.fewer })) } // prettier-ignore
        : {}),
    },
  )
}

const IMAGE_ISSUES = [
  imageIssue(IMAGES[0], SHOP_REPO, 'critical'),
  imageIssue(IMAGES[1], API_REPO, 'medium'),
]

/** The shop's Dockerfile runs as root: Trivy's own finding, a seed like every report row. */
const dockerfileRoot = () => {
  const seed = seedById(1054)
  return seed ? [toFinding(seed)] : []
}

const toFix = (rows: { severity: string }[]) => rows.filter((r) => TO_FIX.has(r.severity)).length
const inView = (project: string | null) => (row: { app_id: number }) =>
  !project || String(appBase(row.app_id).project_id) === project
const worstFirst = (rows: Finding[]) =>
  [...rows].sort(
    (a, b) => Number(TO_FIX.has(b.severity)) - Number(TO_FIX.has(a.severity)) || a.id - b.id,
  )

const HOSTING_FILES: CloudOverview['setup_files']['parts'][number]['files'] = [
  {
    app_id: SHOP,
    app_name: appName(SHOP),
    file: 'edge/wrangler.toml',
    host: 'Cloudflare Workers',
    headers: null,
    crons: [],
  },
  {
    app_id: SHOP,
    app_name: appName(SHOP),
    file: 'vercel.json',
    host: 'Vercel',
    headers: ['Strict-Transport-Security', 'X-Frame-Options'],
    crons: [
      {
        path: '/api/cron/sync-stock',
        schedule: '*/15 * * * *',
        file: 'app/api/cron/sync-stock/route.ts',
        state: 'checked',
      },
      {
        path: '/api/cron/abandoned-carts',
        schedule: '0 9 * * *',
        file: 'app/api/cron/abandoned-carts/route.ts',
        state: 'open',
      },
      {
        path: '/api/cron/cleanup',
        schedule: '0 3 * * 0',
        file: 'app/api/cron/cleanup/route.ts',
        state: 'checked',
      },
    ],
  },
]

function setupFiles(project: string | null): CloudOverview['setup_files'] {
  const mine = inView(project)
  const repos = [SHOP, API].filter((app) => mine({ app_id: app }))
  if (repos.length === 0)
    return { state: 'nothing', to_fix: 0, note: NO_REPO, unchecked: [], parts: [] }
  const part = (
    id: 'workflows' | 'hosting',
    name: string,
    rows: Finding[],
    files = HOSTING_FILES.filter(() => false),
  ) => {
    const issues = worstFirst(rows.filter(mine))
    return {
      id,
      name,
      state: toFix(issues) ? ('issues' as const) : ('clear' as const),
      to_fix: toFix(issues),
      read_at: READ_AT,
      note: '',
      unchecked: [],
      issues,
      files: files.filter(mine),
    }
  }
  const parts: CloudOverview['setup_files']['parts'] = [
    part('workflows', 'CI workflows', WORKFLOWS),
    part('hosting', 'Hosting config', HOSTING, HOSTING_FILES),
    {
      id: 'infrastructure',
      name: 'Infrastructure files',
      state: 'nothing',
      to_fix: 0,
      read_at: READ_AT,
      note: 'Nothing found in Terraform, CloudFormation, Helm or Kubernetes files.',
      unchecked: [],
      issues: [],
      files: [],
    },
  ]
  const count = parts.reduce((n, p) => n + p.to_fix, 0)
  return {
    state: count ? 'issues' : 'clear',
    to_fix: count,
    read_at: READ_AT,
    note: '',
    unchecked: [],
    parts,
  }
}

function containers(project: string | null): CloudOverview['containers'] {
  const mine = inView(project)
  const issues = worstFirst([...COMPOSE, ...dockerfileRoot()].filter(mine))
  const images = IMAGES.filter(mine)
  if (images.length === 0)
    return {
      state: 'nothing',
      to_fix: 0,
      note: NO_REPO,
      unchecked: [],
      files: 0,
      issues: [],
      images: [],
    }
  const count = toFix(issues) + toFix(IMAGE_ISSUES.filter(mine))
  return {
    state: count ? 'issues' : 'clear',
    to_fix: count,
    read_at: READ_AT,
    note: '',
    unchecked: [],
    files: 4,
    issues,
    images,
  }
}

function accounts(): CloudOverview['accounts'] {
  const providers = CLOUD.map((row) => ({
    provider: row.provider,
    name: row.name,
    connected: row.connected,
    status: row.status,
    to_fix: toFix(row.findings),
    checked_at: row.checked_at,
  }))
  const connected = providers.filter((p) => p.connected)
  const count = connected.reduce((n, p) => n + p.to_fix, 0)
  return {
    state: count ? 'issues' : 'clear',
    to_fix: count,
    read_at:
      connected
        .map((p) => p.checked_at ?? '')
        .sort()
        .at(-1) || null,
    note: '',
    unchecked: [],
    providers,
  }
}

function servers(): CloudOverview['servers'] {
  const states = protections().map((p) => p.status)
  const packages = LATEST_AUDIT.data.packages as { top?: unknown[] } | undefined
  const kernel = LATEST_AUDIT.data.kernel as { reboot_needed?: boolean } | undefined
  const count = toFix(LATEST_AUDIT.findings)
  return {
    state: count ? 'issues' : 'clear',
    to_fix: count,
    read_at: LATEST_AUDIT.finished_at,
    note: '',
    unchecked: [],
    servers: [
      {
        id: SERVER.id,
        name: SERVER.name,
        host: SERVER.host,
        is_local: SERVER.is_local,
        status: LATEST_AUDIT.status,
        audited_at: LATEST_AUDIT.finished_at,
        to_fix: count,
        protections_on: states.filter((s) => s === 'on').length,
        protections_off: states.filter((s) => s === 'off').length,
        packages_to_update: packages?.top?.length ?? null,
        reboot_needed: kernel?.reboot_needed ?? null,
      },
    ],
  }
}

/** GET /api/cloud/overview. A project narrows the two repo groups, as the API does. */
export function cloudOverview(q: URLSearchParams): CloudOverview {
  const project = q.get('project_id')
  return {
    setup_files: setupFiles(project),
    containers: containers(project),
    accounts: accounts(),
    servers: servers(),
  }
}

const OWN_ISSUES = [...WORKFLOWS, ...HOSTING, ...COMPOSE, ...IMAGE_ISSUES]

/** One of this page's own issues, for the Issue page; undefined for every other id. */
export function cloudIssue(id: number): FindingDetail | undefined {
  const found = OWN_ISSUES.find((f) => f.id === id)
  if (!found) return undefined
  const seen = { kind: 'first_seen', at: found.first_seen, text: '', user_name: '' }
  return { ...found, timeline: [seen] }
}
