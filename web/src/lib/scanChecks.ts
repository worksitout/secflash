// The checks the New report pop-up offers. Step 1 picks a surface (Website, Code, Accounts); a
// surface is one or more check groups, and step 2 lists its checks under them (Website's are Site
// and Pages), each with a short tip, rough time and flags (Google key, repo, attack). Accounts is
// the logged-in visit, which needs the app's two test accounts.
// `kind` is the API's check name (core/checks.py), except the one "zap" row, which queues
// zap_baseline or zap_full (zapKind). Uses: nothing.
// Used by: NewScanDialog, NewScanSteps, ReportPage, lib/scanFilters (reportKindLabel).

export type GroupId = 'site' | 'pages' | 'code' | 'accounts'

export interface ScanCheck {
  kind: string
  group: GroupId
  /** Sub-header this check sits under within its group (e.g. "Essentials", "Deep scan (ZAP)"). */
  section: string
  title: string
  tip: string
  seconds: number
  needs?: string
  needsRepo?: boolean
  attack?: boolean
  isNew?: boolean
}

export interface Group {
  id: GroupId
  label: string
}

/** The headings of step 2's check list. */
export const GROUPS: Group[] = [
  { id: 'site', label: 'Site' },
  { id: 'pages', label: 'Pages' },
  { id: 'code', label: 'Code' },
  { id: 'accounts', label: 'Accounts' },
]

export interface Surface {
  id: 'website' | 'code' | 'accounts'
  label: string
  /** One line shown next to the surface checkbox on step 1. */
  desc: string
  icon: string
  groups: GroupId[]
}

/** Step 1's choices. Site and Pages are one surface: both look at the same live website, and they
 * only differ in how (from outside, or in a browser). The exact checks stay on step 2. */
export const SURFACES: Surface[] = [
  {
    id: 'website',
    label: 'Website',
    desc: 'The domain, certificate, email, and what loads in the browser.',
    icon: 'globe',
    groups: ['site', 'pages'],
  },
  {
    id: 'code',
    label: 'Code',
    desc: 'The repo: dependencies, secrets and config.',
    icon: 'git-branch',
    groups: ['code'],
  },
  {
    id: 'accounts',
    label: 'Accounts',
    desc: 'A logged-in visit: can one account read another’s data?',
    icon: 'users',
    groups: ['accounts'],
  },
]

export const CHECKS: ScanCheck[] = [
  {
    kind: 'headers',
    group: 'site',
    section: 'Essentials',
    title: 'Security headers',
    seconds: 10,
    tip: 'Checks HTTPS, HSTS, content security policy, framing and caching headers on your key pages.',
  },
  {
    kind: 'tls',
    group: 'site',
    section: 'Essentials',
    title: 'Certificate & domain',
    seconds: 10,
    tip: 'Is the SSL certificate valid, and when do it and the domain expire.',
  },
  {
    kind: 'email_dns',
    group: 'site',
    section: 'Essentials',
    title: 'Email domain',
    seconds: 10,
    tip: 'SPF, DKIM and DMARC records. Can someone send email pretending to be you.',
  },
  {
    kind: 'cors',
    group: 'site',
    section: 'Essentials',
    title: 'CORS',
    seconds: 15,
    isNew: true,
    tip: 'Asks your home page and API with a made-up website as the origin: can another site read the answers, with your visitors logged in? GET and OPTIONS only.',
  },
  {
    kind: 'dns_hygiene',
    group: 'site',
    section: 'Essentials',
    title: 'DNS hygiene',
    seconds: 10,
    isNew: true,
    tip: 'CAA (who may issue your certificates), DNSSEC, and for a domain with mail the MTA-STS policy file and TLS reporting.',
  },
  {
    kind: 'speed',
    group: 'site',
    section: 'Essentials',
    title: 'Lighthouse report',
    seconds: 90,
    needs: 'Google key',
    tip: 'Runs Lighthouse on Google servers (PageSpeed Insights), plus real-visitor numbers from Chrome.',
  },
  {
    kind: 'attack_surface',
    group: 'site',
    section: 'Attack surface',
    title: 'Attack surface',
    seconds: 180,
    isNew: true,
    tip: 'Finds your subdomains and which are live, and open ports, so you spot forgotten servers attackers could use. Also asks each subdomain whether someone else could claim it (subdomain takeover).',
  },
  {
    kind: 'lookalike',
    group: 'site',
    section: 'Attack surface',
    title: 'Lookalike domains',
    seconds: 30,
    isNew: true,
    tip: 'Looks for domains registered to copy yours, which scammers use to phish your users.',
  },
  {
    kind: 'waf_present',
    group: 'site',
    section: 'Attack surface',
    title: 'Web firewall',
    seconds: 15,
    isNew: true,
    tip: 'Checks whether a web firewall (WAF) sits in front of the site.',
  },
  {
    // One row for ZAP in the pop-up. Its detail pane picks passive only (queues zap_baseline) or
    // passive + active attacks (queues zap_full alone: a full run includes the passive rules).
    kind: 'zap',
    group: 'site',
    section: 'Deep scan (ZAP)',
    title: 'ZAP',
    seconds: 300,
    isNew: true,
    tip: 'OWASP ZAP crawls the site and reads every page and response for security problems. Optionally it also sends active attacks, for apps you are authorized to test.',
  },
  {
    kind: 'api_test',
    group: 'site',
    section: 'API',
    title: 'API testing',
    seconds: 180,
    attack: true,
    isNew: true,
    tip: 'Sends unusual inputs at your API endpoints, from the OpenAPI spec, to find ones that crash or leak data. Only on targets you are authorized to test.',
  },
  {
    kind: 'load_test',
    group: 'site',
    section: 'Load test',
    title: 'Load test',
    seconds: 180,
    attack: true,
    isNew: true,
    tip: 'Sends many visitors at once with Locust to see when the app slows or errors. Only on targets you are authorized to test.',
  },
  {
    kind: 'kev_check',
    group: 'site',
    section: 'Known-exploited holes',
    title: 'Known-exploited holes',
    seconds: 600,
    attack: true,
    isNew: true,
    tip: 'Tests the live site for holes attackers are really using, from CISA’s list, with Nuclei’s templates. Sends real exploit requests. Only on targets you are authorized to test, and only ever started by you.',
  },
  {
    kind: 'page_visit',
    group: 'pages',
    section: 'Browser & privacy',
    title: 'Page visit',
    seconds: 60,
    tip: 'Opens your pages like a visitor and records scripts, cookies before consent, mixed content, browser storage and the data flow map.',
  },
  {
    kind: 'js_checks',
    group: 'pages',
    section: 'Browser & privacy',
    title: 'Keys & outdated libraries',
    seconds: 20,
    tip: 'Scans the JavaScript your pages load for leaked keys and known-vulnerable libraries.',
  },
  {
    kind: 're_static',
    group: 'pages',
    section: 'RE exposure',
    title: 'What the JavaScript gives away',
    seconds: 20,
    isNew: true,
    tip: 'Reads the JavaScript your pages load for public source maps, readable code, internal addresses, hidden admin routes and logic that belongs on the server.',
  },
  {
    kind: 're_probe',
    group: 'pages',
    section: 'RE exposure',
    title: 'API docs, debug pages and limits',
    seconds: 40,
    isNew: true,
    tip: 'Asks for public API docs, GraphQL introspection and debug pages, checks error pages for stack traces, and whether your API sends extra user data or has no rate limit. Plain requests, no attacks.',
  },
  {
    kind: 'exposed',
    group: 'pages',
    section: 'Exposed files',
    title: 'Exposed files',
    seconds: 120,
    tip: 'Asks for files that should never be public, like .env or a .git folder, and checks what comes back.',
  },
  {
    kind: 'admin_panels',
    group: 'pages',
    section: 'Exposed files',
    title: 'Admin panels',
    seconds: 15,
    isNew: true,
    tip: 'Asks 17 well-known admin addresses (phpMyAdmin, Adminer, the Tomcat manager, WordPress and other back-office logins) and 7 of AI and vector tools (Ollama, Qdrant, Jupyter and others), and reports only a page that is clearly that panel or tool. Never tries a login.',
  },
  {
    kind: 'code_scan',
    group: 'code',
    section: 'Repository',
    title: 'Code scan',
    seconds: 120,
    needsRepo: true,
    tip: 'Clones the repo and checks packages with known holes, keys anywhere in the git history, Docker and config files, GitHub workflow files, and risky patterns in your code (SQL built from strings, eval, shell commands, weak crypto).',
  },
  {
    // Started from the dashboard only, and only once both test accounts are set (App settings).
    kind: 'access_check',
    group: 'accounts',
    section: 'Logged-in visit',
    title: 'Logged-in visit',
    // Worst case: 180 s per account, then up to 200 addresses at 2 a second.
    seconds: 420,
    isNew: true,
    tip: 'Signs in as your two test accounts and reads the app’s pages with GET only, never following logout, delete or pay links. Then it asks for one account’s pages as the other account and with no login: can someone read data that isn’t theirs?',
  },
]

export const CHECK = Object.fromEntries(CHECKS.map((c) => [c.kind, c])) as Record<string, ScanCheck>

/** The two check kinds the one ZAP row queues (the API, schedules, re-checks and MCP use these). */
export const ZAP_RUNS: ScanCheck[] = [
  {
    kind: 'zap_baseline',
    group: 'site',
    section: 'Deep scan (ZAP)',
    title: 'ZAP passive scan',
    seconds: 300,
    tip: 'OWASP ZAP crawls the site and reads its pages and traffic. It sends nothing harmful.',
  },
  {
    kind: 'zap_full',
    group: 'site',
    section: 'Deep scan (ZAP)',
    title: 'ZAP active scan',
    seconds: 1200,
    attack: true,
    tip: 'OWASP ZAP crawls the site, reads it, and sends active attacks such as SQL injection and XSS.',
  },
]

/** The API kind the ZAP row runs: zap_full when active attacks are ticked, else zap_baseline. */
export function zapKind(active: boolean): string {
  return active ? 'zap_full' : 'zap_baseline'
}

/** Every real check kind with its title (the pop-up's rows minus the ZAP row, plus the two ZAP
 * kinds), for pages that label a report's kinds (ReportPage, reportKindLabel). */
export const ALL_CHECKS: ScanCheck[] = [...CHECKS.filter((c) => c.kind !== 'zap'), ...ZAP_RUNS]
const SECONDS = new Map([...CHECKS, ...ZAP_RUNS].map((c) => [c.kind, c.seconds]))

// Bundles: several light, read-only checks that nearly everyone wants, offered as one entry (one
// toggle runs them all) instead of a row each. The modal shows a bundle's blurb + the list of what
// it includes; heavier or opt-in checks stay individual.
export interface Bundle {
  id: string
  group: GroupId
  label: string
  /** Two short paragraphs for the detail pane. */
  blurb: string[]
  /** The check kinds this bundle runs. */
  kinds: string[]
}

export const BUNDLES: Bundle[] = [
  {
    id: 'site_basics',
    group: 'site',
    label: 'Site basics',
    blurb: [
      'The quick, safe checks every site should pass, run as one. They look at how your pages ' +
        'are served, which other sites may read your answers (CORS), your certificate, domain ' +
        'and DNS, your email set-up, whether a web firewall is in ' +
        'front, and what your name looks like from the outside.',
    ],
    kinds: [
      'headers',
      'tls',
      'email_dns',
      'cors',
      'dns_hygiene',
      'waf_present',
      'lookalike',
      'attack_surface',
    ],
  },
]

/** Every kind that belongs to a bundle (so the list shows it inside the bundle, not on its own). */
export const BUNDLED_KINDS = new Set(BUNDLES.flatMap((b) => b.kinds))

/** Which checks start ticked when a surface is selected (the basics bundle + Speed on the site). */
export const GROUP_DEFAULT: Record<GroupId, string[]> = {
  site: [
    'headers',
    'tls',
    'email_dns',
    'cors',
    'dns_hygiene',
    'waf_present',
    'lookalike',
    'attack_surface',
    'speed',
  ],
  pages: ['page_visit', 'js_checks', 're_static', 're_probe', 'admin_panels'],
  code: ['code_scan'],
  accounts: ['access_check'],
}

/** Check groups ticked by default on step 1: Code only when the app has a repo, Accounts only
 * when both test accounts are set (a full report adds the logged-in visit then too). */
export function defaultSurfaces(
  hasRepo: boolean,
  hasSite = true,
  accountsReady = false,
): GroupId[] {
  if (!hasSite) return hasRepo ? ['code'] : [] // a repo-only app: the code scan only
  const out: GroupId[] = ['site', 'pages']
  if (hasRepo) out.push('code')
  if (accountsReady) out.push('accounts')
  return out
}

/** "about 2 minutes" for the picked checks (they run one after another, worst case). */
export function estimate(kinds: Iterable<string>): string {
  const total = [...new Set(kinds)].reduce((s, k) => s + (SECONDS.get(k) ?? 0), 0)
  if (total === 0) return 'nothing picked'
  if (total < 60) return 'under a minute'
  return `about ${Math.round(total / 60)} min`
}

/** What New scan starts with when it is given API check kinds (the report's "Run them"): the
 * matching rows ticked (both ZAP runs become the one ZAP row, passive only) and their surfaces
 * picked. Attack-style checks are never pre-ticked: those stay a person's own choice. Null when
 * none of the kinds is a row here. */
export function seedChecks(
  apiKinds: readonly string[],
): { kinds: Set<string>; groups: Set<GroupId> } | null {
  const kinds = new Set<string>()
  for (const k of apiKinds) {
    const row = k === 'zap_baseline' || k === 'zap_full' ? 'zap' : k
    const c = CHECK[row]
    if (!c || c.attack) continue
    kinds.add(row)
  }
  if (kinds.size === 0) return null
  return { kinds, groups: new Set([...kinds].map((k) => CHECK[k].group)) }
}
