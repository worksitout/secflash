// Turns a finding's raw evidence (a JSON object from the check) into something a person can read:
// short values become labelled facts with units ("Size 1.8 KB", "Whitespace 16%", "Average line
// length 44.5 characters"), long values (lists, samples, headers, JSON) become full-width blocks,
// and internal keys are hidden (fix_prompt is what Copy fix prompt copies; strategy, devices and
// the ZAP ids are shown elsewhere; a code finding's flows are drawn by report/Flow, a leaked
// key's places by report/Places). "framework" becomes a fact like "Built with Next.js". Nothing
// is cut off: long text goes into a scrolling block instead. rawEvidence() is the "Show raw" view.
// Uses: src/api/report. Used by: report/Evidence, tests.
import type { Row } from '@/api/report'

/** What the evidence needs of a row: an Issues, server or Monitoring row can give the same. */
export type EvidenceRow = Pick<Row, 'evidence' | 'check_id' | 'source' | 'locations' | 'count'> & {
  where?: string
}

export interface EvFact {
  label: string
  value: string
}
export interface EvBlock {
  label: string
  text: string
}
export interface Formatted {
  facts: EvFact[]
  blocks: EvBlock[]
}

/** Keys that never show: shown elsewhere on the row, or internal. */
const HIDDEN = new Set([
  'fix_prompt',
  'devices',
  'per_device',
  'strategy',
  'possible',
  'plugin_id',
  'confidence',
  'scan_type',
  'mode',
  'tags',
  'template',
  'audit',
  'lighthouse_category',
  'framework',
  'flows',
  'places',
  'places_count',
  'key_status', // drawn by report/KeyStatus
])

const FRAMEWORKS: Record<string, string> = {
  next: 'Next.js',
  nextjs: 'Next.js',
  nuxt: 'Nuxt',
  react: 'React',
  vue: 'Vue',
  svelte: 'Svelte',
  sveltekit: 'SvelteKit',
  angular: 'Angular',
  astro: 'Astro',
  remix: 'Remix',
  gatsby: 'Gatsby',
  vite: 'Vite',
  ember: 'Ember',
  blazor: 'Blazor',
  drupal: 'Drupal',
  wordpress: 'WordPress',
}

type Fmt = (v: unknown, row: EvidenceRow) => string

const CODE_USE: Record<string, string> = {
  imported: 'Yes: your code imports it',
  build: 'Only by the build',
  none: 'No: nothing in your code imports it',
  unknown: 'Couldn’t tell',
}

const num = (v: unknown) => (typeof v === 'number' ? v : Number(v))
const round = (n: number, d = 1) => String(Math.round(n * 10 ** d) / 10 ** d)

export function bytes(v: unknown): string {
  const n = num(v)
  if (!Number.isFinite(n)) return String(v)
  if (n < 1000) return `${n} B`
  if (n < 1_000_000) return `${round(n / 1000)} KB`
  return `${round(n / 1_000_000)} MB`
}
export function ms(v: unknown): string {
  const n = num(v)
  if (!Number.isFinite(n)) return String(v)
  return n >= 1000 ? `${round(n / 1000)} s` : `${Math.round(n)} ms`
}
export function pct(v: unknown): string {
  const n = num(v)
  return Number.isFinite(n) ? `${Math.round(n <= 1 ? n * 100 : n)}%` : String(v)
}
const chars: Fmt = (v) => `${round(num(v))} characters`
const count: Fmt = (v) => num(v).toLocaleString('en-GB')
/** A speed metric in its own unit: CLS has none, the rest are times. */
const metric: Fmt = (v, row) => (/cls/i.test(row.check_id) ? round(num(v), 3) : ms(v))

/** Known keys: their label and how to show the value. */
const KNOWN: Record<string, [string, Fmt?]> = {
  bytes: ['Size', bytes],
  size: ['Size', bytes],
  avg_line: ['Average line length', chars],
  whitespace: ['Whitespace', pct],
  avg_name: ['Average name length', chars],
  files: ['Files'],
  file_count: ['Files found', count],
  routes: ['Routes'],
  route_count: ['Routes found', count],
  comments: ['Developer comments', count],
  console: ['Console logging calls', count],
  examples: ['Examples'],
  value: ['Measured', metric],
  good: ['Good at or below', metric],
  poor: ['Poor above', metric],
  score: ['Lighthouse score', (v) => `${v} / 100`],
  savings_ms: ['Possible time saved', ms],
  detail: ['Detail'],
  items: ['Elements'],
  record: ['DNS record'],
  tried: ['Selectors tried', (v) => (Array.isArray(v) ? v.join(', ') : String(v))],
  status: ['HTTP status'],
  final_url: ['Final address'],
  header: ['Header'],
  statuses: [
    'Responses by status',
    (v) =>
      Object.entries(v as Record<string, number>)
        .map(([k, n]) => `${k} ×${n}`)
        .join(' · '),
  ],
  first_blocked_at: ['Blocked at request', count],
  stopped_early: ['Stopped early', (v) => (v ? 'Yes' : 'No')],
  samples: ['Sample responses'],
  requests: ['Requests sent', count],
  rps: ['Requests per second', (v) => round(num(v))],
  median_ms: ['Median response time', ms],
  p95_ms: ['Slowest 5% took at least', ms],
  block: [
    'Firewall',
    (v) => {
      const b = v as Record<string, string>
      return [b.vendor, b.kind, b.evidence].filter(Boolean).join(' · ')
    },
  ],
  extracted: ['Values found (masked)'],
  matcher: ['Matched'],
  cwe: ['Weakness (CWE)', (v) => (num(v) > 0 ? `CWE-${v}` : 'none given')],
  reference: ['References', (v) => String(v).split(/\s+/).filter(Boolean).join('\n')],
  risk: ['ZAP risk (confidence)'],
  content_type: ['Content type'],
  url: ['Address'],
  urls: ['Where ZAP saw it'],
  // Dependency risk (code scan, JavaScript checks): EPSS, the CISA KEV list, licences.
  epss_percent: ['Chance of attack in 30 days (EPSS)', (v) => `${round(num(v), 2)}%`],
  epss_percentile: ['Likelier than (EPSS percentile)', (v) => `${round(num(v))}% of CVEs`],
  epss_cve: ['EPSS for'],
  exploit_data: ['Exploit data'],
  kev_added: ['On CISA’s exploited list since'],
  kev_due: ['CISA due date'],
  kev: ['Exploited (CISA KEV)', (v) => kevLines(v)],
  package_count: ['Packages', count],
  from_registry: ['Licence from the registry, not the lockfile', count],
  legal_advice: ['Legal advice'],
  // Whether the repo's own code imports the package (code scan).
  code_use: ['Used by your code', (v) => CODE_USE[String(v)] ?? String(v)],
  code_use_why: ['Why we couldn’t tell'],
  imported_files: ['Files that import it', count],
  imported_in: ['Imported in'],
  build_use: ['The build uses it in'],
  needed_by: ['Needed by'],
  indirect: ['Comes in through another package', (v) => (v ? 'Yes' : 'No')],
  // A package with several vulnerable versions in one lockfile: one line per version.
  versions: ['Vulnerable versions', (v) => versionLines(v)],
  capped: ['Why it isn’t critical'],
  // AI agent config files (code scan): where in the file, never a value.
  found: ['Where'],
  // A leaked key (code scan): the primary place; the others are listed by report/Places.
  in_newest_commit: ['Still in the newest commit', (v) => (v ? 'Yes' : 'No')],
}

/** One line per KEV entry: "CVE-… · name · added … · due … · used by ransomware". */
function kevLines(v: unknown): string {
  if (!Array.isArray(v)) return String(v)
  return v
    .map((e: Record<string, unknown>) =>
      [
        e.cve,
        e.name,
        e.added && `added ${e.added}`,
        e.due && `due ${e.due}`,
        e.ransomware ? 'used by ransomware' : '',
      ]
        .filter(Boolean)
        .join(' · '),
    )
    .join('\n')
}

/** One line per version: "1.0.0 · 2 holes (GHSA-…) · fixed in 1.0.3 · dev only". */
function versionLines(v: unknown): string {
  if (!Array.isArray(v)) return String(v)
  return v
    .map((e: Record<string, unknown>) => {
      if (e == null || typeof e !== 'object') return String(e)
      const ids = Array.isArray(e.ids) ? e.ids.map(String) : []
      const fixed = Array.isArray(e.fixed_in) ? e.fixed_in.map(String) : []
      return [
        e.version,
        ids.length > 0 && `${ids.length} hole${ids.length === 1 ? '' : 's'} (${ids.join(', ')})`,
        fixed.length > 0 ? `fixed in ${fixed[fixed.length - 1]}` : ids.length > 0 && 'no fix yet',
        e.on_live_site === true && 'on the live site',
        e.dev_only === true && 'dev only',
        e.indirect === true && 'through another package',
      ]
        .filter(Boolean)
        .join(' · ')
    })
    .join('\n')
}

/** "first_blocked_at" → "First blocked at". */
export function humanKey(k: string): string {
  const s = k.replace(/_ms$/, ' (ms)').replace(/[_-]+/g, ' ').trim()
  return s.charAt(0).toUpperCase() + s.slice(1)
}

const isScalar = (v: unknown) => v == null || ['string', 'number', 'boolean'].includes(typeof v)
const LONG = 90

function zapUrls(v: unknown): string {
  const lines: string[] = []
  for (const u of (v as Record<string, unknown>[]) ?? []) {
    const bits = [String(u.method ?? 'GET'), String(u.url ?? '')]
    if (u.param) bits.push(`param=${u.param}`)
    lines.push(bits.join('  '))
    if (u.evidence) lines.push(`  ${String(u.evidence)}`)
  }
  return lines.join('\n')
}

function scalarText(v: unknown): string {
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'number') return v.toLocaleString('en-GB')
  return String(v)
}

/** The row's evidence as facts and blocks. */
export function formatEvidence(row: EvidenceRow): Formatted {
  const ev = (row.evidence ?? {}) as Record<string, unknown>
  const facts: EvFact[] = []
  const blocks: EvBlock[] = []
  if (row.locations.length > 1)
    blocks.push({ label: `Where (${row.count} places)`, text: row.locations.join('\n') })
  const fw = typeof ev.framework === 'string' ? ev.framework : ''
  if (fw) facts.push({ label: 'Built with', value: FRAMEWORKS[fw.toLowerCase()] ?? fw })
  const per = ev.per_device as Record<string, Record<string, unknown>> | undefined
  if (per && Object.keys(per).length > 1) {
    const shown = Object.entries(per).map(([d, x]) => {
      const raw = x.value ?? x.p75 ?? x.detail
      const v = typeof raw === 'number' ? metric(raw, row) : String(raw ?? '')
      return `${d.charAt(0).toUpperCase()}${d.slice(1)} ${v}`
    })
    facts.push({ label: 'By device', value: shown.join(' · ') })
  }
  for (const [k, v] of Object.entries(ev)) {
    if (HIDDEN.has(k) || v == null || v === '' || (Array.isArray(v) && v.length === 0)) continue
    if (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) continue
    const [label, fmt] = KNOWN[k] ?? [humanKey(k)]
    if (k === 'urls' && row.source === 'zap') {
      blocks.push({ label, text: zapUrls(v) })
      continue
    }
    if (fmt) {
      const text = fmt(v, row)
      if (text.length > LONG || text.includes('\n')) blocks.push({ label, text })
      else facts.push({ label, value: text })
      continue
    }
    if (Array.isArray(v)) {
      const items = v.map((i) => (isScalar(i) ? scalarText(i) : JSON.stringify(i, null, 2)))
      if (items.length === 1 && items[0].length <= LONG && !items[0].includes('\n'))
        facts.push({ label, value: items[0] })
      else blocks.push({ label, text: items.join('\n') })
      continue
    }
    if (isScalar(v)) {
      const text = scalarText(v)
      if (text.length > LONG || text.includes('\n')) blocks.push({ label, text })
      else facts.push({ label, value: text })
      continue
    }
    blocks.push({ label, text: JSON.stringify(v, null, 2) })
  }
  return { facts, blocks }
}

/** The evidence as stored, for "Show raw" (without fix_prompt, which Copy fix prompt copies). */
export function rawEvidence(row: EvidenceRow): string {
  const ev = { ...((row.evidence ?? {}) as Record<string, unknown>) }
  delete ev.fix_prompt
  return JSON.stringify(ev, null, 2)
}
