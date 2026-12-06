// What each check saw on the last report, per app (GET /api/apps/:id/results): the headers, the page
// visit's third parties, cookies and storage, certificates and DNS. Third parties are made up too:
// Example Metrics, Examplepay and Example Chat. Also the facts about the host and the SBOM counts a report
// shows. Their shapes are the ones lib/results and the Security page read.
// Uses: api/report, api/types, lib/results, demo/fixtures (scan-plan, seeds-domain, time, world).
// Used by: demo/fixtures (report-groups, apps).
import type { HostFact, SbomInfo } from '@/api/report'
import type { CheckResult } from '@/api/types'
import type {
  DataFlow,
  EmailDnsData,
  JsChecksData,
  LookalikeData,
  PageCookie,
  PageScript,
  PageVisitData,
  StoredItem,
  TlsData,
} from '@/lib/results'
import { sbomCounts } from './inventory'
import { finishedAt, planOf } from './scan-plan'
import { LOOKALIKES } from './seeds-domain'
import { ahead } from './time'
import { API, appBase, DOCS, DOMAIN, SHOP } from './world'

const BEACON = {
  host: 'js.examplemetrics.example',
  owner: 'Example Metrics',
  category: 'analytics',
}
const EXAMPLEPAY = { host: 'js.examplepay.example', owner: 'Examplepay', category: 'payments' }
const CHAT = { host: 'cdn.examplechat.example', owner: 'Example Chat', category: 'support' }
const VIDEO = { host: 'embed.harborvideo.example', owner: 'Harbor Video', category: 'video' }

const script = (who: typeof BEACON, path: string, bytes: number): PageScript => ({
  url: `https://${who.host}/${path}`,
  host: who.host,
  third_party: true,
  owner: who.owner,
  category: who.category,
  bytes,
  in_main_frame: true,
})

const own = (host: string, path: string, bytes: number): PageScript => ({
  url: `https://${host}/${path}`,
  host,
  third_party: false,
  owner: '',
  bytes,
  in_main_frame: true,
})

const flow = (
  who: typeof BEACON,
  country: string,
  in_eu: boolean,
  requests: number,
): DataFlow => ({ ...who, company: who.owner, country, in_eu, requests })

const cookie = (
  name: string,
  domain: string,
  flags: Partial<PageCookie> & { owner?: string },
): PageCookie => ({
  name,
  domain,
  path: '/',
  secure: true,
  httpOnly: true,
  sameSite: 'Lax',
  third_party: false,
  owner: '',
  ...flags,
})

function page(
  url: string,
  scripts: PageScript[],
  cookies: PageCookie[],
  data_flow: DataFlow[],
  storage: StoredItem[] = [],
) {
  return {
    url,
    final_url: url,
    status: 200,
    load_ms: 1400 + url.length * 12,
    scripts,
    cookies,
    third_party_hosts: data_flow.map((f) => f.host),
    requests: 40 + scripts.length * 6,
    storage,
    data_flow,
  }
}

const SHOP_HOST = `shop.${DOMAIN}`
const SHOP_VISIT: PageVisitData = {
  pages: [
    page(
      `https://${SHOP_HOST}/`,
      [
        own(SHOP_HOST, '_next/static/chunks/main-3fa1.js', 212_000),
        own(SHOP_HOST, '_next/static/chunks/8124-a19c.js', 148_000),
        script(BEACON, 'b.js', 42_400),
        script(CHAT, 'widget.js', 84_200),
      ],
      [
        cookie('cart_session', SHOP_HOST, { secure: false, httpOnly: false }),
        cookie('_bm_id', '.examplemetrics.example', {
          third_party: true,
          owner: 'Example Metrics',
          sameSite: 'None',
          httpOnly: false,
        }),
      ],
      [flow(BEACON, 'US', false, 6), flow(CHAT, 'DE', true, 3)],
      [{ area: 'local', key: 'hg_theme', kind: 'other' }],
    ),
    page(
      `https://${SHOP_HOST}/checkout`,
      [
        own(SHOP_HOST, '_next/static/chunks/checkout-77b2.js', 96_000),
        script(BEACON, 'b.js', 42_400),
        script(EXAMPLEPAY, 'v3/pay.js', 61_300),
      ],
      [cookie('checkout_id', SHOP_HOST, {})],
      [flow(BEACON, 'US', false, 4), flow(EXAMPLEPAY, 'IE', true, 8)],
      [{ area: 'session', key: 'hg_cart_email', kind: 'email' }],
    ),
  ],
  js_files: [],
  errors: [],
}

const DOCS_HOST = `docs.${DOMAIN}`
const DOCS_VISIT: PageVisitData = {
  pages: [
    page(
      `https://${DOCS_HOST}/guides/returns`,
      [own(DOCS_HOST, 'assets/jquery-3.4.1.min.js', 88_100), script(VIDEO, 'player.js', 118_000)],
      [
        cookie('vp_uid', '.harborvideo.example', {
          third_party: true,
          owner: 'Harbor Video',
          sameSite: 'None',
          httpOnly: false,
        }),
      ],
      [flow(VIDEO, 'NL', true, 5)],
    ),
  ],
}

const API_HOST = `api.${DOMAIN}`
const API_VISIT: PageVisitData = {
  pages: [page(`https://${API_HOST}/docs`, [own(API_HOST, 'assets/redoc.js', 402_000)], [], [])],
}

const LIBS: Record<number, JsChecksData> = {
  [SHOP]: { files_scanned: 18, libraries: [] },
  [DOCS]: {
    files_scanned: 4,
    libraries: [
      {
        library: 'jquery',
        version: '3.4.1',
        cves: ['CVE-2020-11022'],
        issues: ['Potential XSS vulnerability in jQuery'],
      },
    ],
  },
  [API]: { files_scanned: 2, libraries: [] },
}

const VISITS: Record<number, PageVisitData> = {
  [SHOP]: SHOP_VISIT,
  [DOCS]: DOCS_VISIT,
  [API]: API_VISIT,
}

const CERT_DAYS: Record<number, number> = { [SHOP]: 61, [DOCS]: 72, [API]: 44 }

const tls = (app: number): TlsData => ({
  certificate: {
    ok: true,
    not_after: ahead(CERT_DAYS[app] * 24),
    issuer: 'Harbor Demo CA',
    protocol: 'TLSv1.3',
  },
  domain: { ok: true, domain: DOMAIN, expires: ahead(243 * 24) },
})

const EMAIL: EmailDnsData = {
  domain: DOMAIN,
  mx: [`10 mail.${DOMAIN}.`],
  spf: [`v=spf1 include:_spf.mail.${DOMAIN} -all`],
  spf_lookups: 3,
  dkim_selectors_found: ['harbor1'],
  dmarc: [`v=DMARC1; p=none; rua=mailto:dmarc@${DOMAIN}`],
  dmarc_policy: 'none',
  mta_sts: false,
  verdict: 'can',
  verdict_text: 'Someone can send email pretending to be you.',
}

const HEADERS: Record<string, string> = {
  'cache-control': 'public, max-age=0, must-revalidate',
  'content-type': 'text/html; charset=utf-8',
  server: 'nginx/1.24.0',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'SAMEORIGIN',
}

function headerPages(app: number) {
  return (appBase(app).pages ?? []).slice(0, 2).map((p) => ({
    url: p.url,
    status: 200,
    final_url: p.url,
    redirects: [],
    headers: HEADERS,
  }))
}

function lookalike(app: number): LookalikeData {
  const cut = app === DOCS
  return {
    domain: DOMAIN,
    lookalikes: LOOKALIKES.length,
    checked: cut ? 361 : 379,
    total: 379,
    partial: cut,
  }
}

export function resultsOf(id: number): CheckResult[] {
  const app = appBase(id).id
  const plan = planOf(app, 'r0')
  const row = (source: string, data: object): CheckResult => ({
    source,
    data: { ...data },
    at: finishedAt(plan),
    scan_id: plan.id,
    notes: [],
  })
  const out = [
    row('headers', { pages: headerPages(app) }),
    row('tls', tls(app)),
    row('email_dns', EMAIL),
    row('exposed', { nuclei: 'ran' }),
    row('waf_present', { vendor: null }),
    row('page_visit', VISITS[app]),
    row('js_checks', LIBS[app]),
    row('lookalike', lookalike(app)),
  ]
  // The Security page's SBOM link is a fixed /api address, so the demo doesn't offer it there.
  if (appBase(app).repo)
    out.push(row('code_scan', { commit: '4e1f0a9c2b7d6e35', sbom: { stored: false } }))
  return out
}

export const certDaysLeft = (app: number) => CERT_DAYS[app]

const fact = (
  finding_id: number,
  title: string,
  values: string[],
  where: string,
  template: string,
): HostFact => ({ finding_id, title, values, where, template })

const hostFacts = (site: string, base: number): HostFact[] => [
  fact(base, 'Detect SSL Certificate Issuer', ['Harb…Demo CA'], `${site}:443`, 'ssl-issuer'),
  fact(base + 1, 'TLS Version - Detect', ['tls13'], `${site}:443`, 'tls-version'),
  fact(base + 2, 'MX Record Detection', [`10 m…ple.`], DOMAIN, 'mx-fingerprint'),
]

/** Facts about the host: not issues, not scored, and no pages of their own. */
export const HOST_FACTS: Record<number, HostFact[]> = {
  [SHOP]: hostFacts(SHOP_HOST, 9001),
  [DOCS]: hostFacts(DOCS_HOST, 9011),
  [API]: hostFacts(API_HOST, 9021),
}

/** A short CycloneDX file, so Download SBOM works with no server behind it. */
function sbomFile(name: string, packages: [string, string][]) {
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      component: { type: 'application', name },
      properties: [{ name: 'note', value: 'SecFlash demo data: a shortened list.' }],
    },
    components: packages.map(([pkg, version]) => ({ type: 'library', name: pkg, version })),
  }
  return `data:application/json,${encodeURIComponent(JSON.stringify(bom, null, 2))}`
}

export const SBOM_COUNTS: Record<number, SbomInfo> = {
  [SHOP]: {
    ...sbomCounts(SHOP),
    href: sbomFile('harbor-shop', [
      ['next', '14.2.20'],
      ['lodash', '4.17.20'],
    ]),
  },
  [API]: {
    ...sbomCounts(API),
    href: sbomFile('harbor-api', [
      ['express', '4.18.2'],
      ['body-parser', '1.20.1'],
    ]),
  },
}
