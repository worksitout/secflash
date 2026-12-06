// Report facts the API keeps in Python and the dashboard never gets as data: which checks feed each
// subgroup, each check's label and usual run time, and the words on each group. Copied from
// core/codes, core/checks and app/services/report_groups so demo reports read like real ones.
// Uses: lib/issueCodes. Used by: demo/fixtures (scores, scans, report-groups, reports, compare).
import { CODE_GROUPS } from '@/lib/issueCodes'

export type GroupKey = 'security' | 'exposure' | 'speed' | 'email'

export const GROUP_KEYS: GroupKey[] = ['security', 'exposure', 'speed', 'email']

/** The catalogue's groups a report has: Threats are outside them. */
export const REPORT_GROUPS = CODE_GROUPS.filter((g) => GROUP_KEYS.some((k) => k === g.key))

export const SOURCES: Record<GroupKey, Record<number, string[]>> = {
  security: {
    100: ['headers', 'cors'],
    200: ['tls', 'headers'],
    300: ['waf_present', 'attack_surface', 'exposed', 'admin_panels'],
    400: ['page_visit', 'js_checks'],
    500: ['page_visit'],
    600: ['zap_baseline', 'zap_full', 'api_test', 'kev_check'],
    700: ['code_scan'],
    800: ['code_scan'],
  },
  exposure: {
    100: ['re_static', 'exposed'],
    200: ['re_static', 're_probe', 'exposed'],
    300: ['js_checks', 'page_visit', 'exposed'],
    400: ['page_visit', 're_static', 'exposed'],
  },
  speed: { 100: ['speed'], 200: ['speed'], 300: ['speed'], 400: ['speed'], 500: ['load_test'] },
  email: { 100: ['email_dns', 'dns_hygiene'], 200: ['tls', 'lookalike', 'dns_hygiene'] },
}

/** Every check that feeds a group. */
export const groupSources = (g: GroupKey) => [...new Set(Object.values(SOURCES[g]).flat())]

export const CHECK_LABEL: Record<string, string> = {
  headers: 'Security headers',
  tls: 'Certificate and domain expiry',
  email_dns: 'Email domain (SPF, DKIM, DMARC)',
  speed: 'Speed (PageSpeed Insights and CrUX)',
  page_visit: 'Page visit (scripts, cookies, mixed content)',
  exposed: 'Exposed files (own list and Nuclei)',
  code_scan: 'Code (GitHub repo)',
  zap_baseline: 'Deep scan (ZAP baseline)',
  zap_full: 'Deep scan (ZAP full, attack mode)',
  load_test: 'Load test (Locust)',
  js_checks: 'Keys and outdated libraries in JS',
  attack_surface: 'Attack surface (subdomains, ports)',
  lookalike: 'Lookalike domains',
  re_static: 'RE exposure: what the JavaScript gives away',
  re_probe: 'RE exposure: API docs, debug pages, errors, rate limits',
  waf_present: 'Web firewall in front?',
  cors: 'CORS (which other sites may read your answers)',
  dns_hygiene: 'DNS hygiene (CAA, DNSSEC, MTA-STS policy, TLS-RPT)',
  admin_panels: 'Admin panels open to the internet',
  api_test: 'API testing (Schemathesis)',
  kev_check: 'Known-exploited holes (Nuclei)',
}

export const ATTACK_CHECKS = ['zap_full', 'load_test', 'api_test', 'kev_check']

export const CHECK_SECONDS: Record<string, number> = {
  headers: 6,
  tls: 9,
  email_dns: 13,
  speed: 54,
  page_visit: 38,
  exposed: 72,
  code_scan: 96,
  zap_baseline: 240,
  zap_full: 840,
  js_checks: 21,
  attack_surface: 14,
  lookalike: 150,
  re_static: 12,
  re_probe: 17,
  waf_present: 4,
  cors: 5,
  dns_hygiene: 7,
  admin_panels: 11,
  api_test: 190,
  kev_check: 480,
}

export const BLURB: Record<GroupKey, string> = {
  security:
    'Headers, encryption, the firewall in front of the site, third-party scripts, privacy, and ZAP’s attack tests.',
  exposure: 'What someone reading your public files learns: source, routes, keys and leftovers.',
  speed:
    'PageSpeed Insights (Lighthouse) per device, real-visitor numbers from Chrome, and how much traffic the site takes. The score is mobile performance, which Google ranks on.',
  email:
    'Whether mail can be sent as your domain, and look-alike domains that could be used for phishing.',
}

export const HOW: Record<GroupKey, string> = {
  security: '100 minus points per open issue: fix now −25, fix soon −8, good to know −1.',
  exposure:
    '100 minus a weight per kind of giveaway, each kind counted once. Public source maps and secret keys weigh most.',
  speed:
    'Google PageSpeed Insights’ own performance score for mobile. Accessibility and best practices show their own Lighthouse scores per section; SEO is not part of SecFlash.',
  email: '100 minus points per open issue: fix now −25, fix soon −8, good to know −1.',
}

/** Findings' weight in the Exposure score (core/scoring.py). */
export const RE_WEIGHTS: Record<string, number> = {
  're.source_map_public': 30,
  're.overexposed_response': 20,
  're.debug_endpoints': 15,
  're.internal_urls': 10,
  're.hidden_routes': 10,
  're.openapi_public': 10,
  're.verbose_errors': 10,
  're.api_no_rate_limit': 10,
  're.comments_left': 3,
  're.html_comments': 3,
  're.generator_version': 3,
  'headers.version_leak': 3,
}

export const PENALTY: Record<string, number> = { critical: 25, medium: 8, info: 1 }

/** Points one open finding costs its group (core/scoring.py). */
export const findingPoints = (group: string, check_id: string, severity: string) =>
  group === 'exposure'
    ? (RE_WEIGHTS[check_id] ?? PENALTY[severity] ?? 0)
    : (PENALTY[severity] ?? 0)
