// Threats grouped the way the API groups them (app.services.threat_packages): one row per package
// to act on, each package's advisories as a paged list, and the package counts of the summary.
// Each function takes the threats it groups.
// Uses: api/types. Used by: demo/fixtures/threats, demo/routes.
import type {
  Threat,
  ThreatAdvisory,
  ThreatMatch,
  ThreatPackage,
  ThreatSummary,
} from '@/api/types'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown']
type View = 'update' | 'no_fix' | 'fixed'
type Pair = { t: Threat; m: ThreatMatch }

/** Every match with its threat, by package. */
function groups(threats: Threat[]): Map<string, Pair[]> {
  const out = new Map<string, Pair[]>()
  for (const t of threats)
    for (const m of t.matches) {
      const key = `${m.ecosystem}/${m.name}`
      out.set(key, [...(out.get(key) ?? []), { t, m }])
    }
  return out
}

function viewOf(pairs: Pair[]): View {
  const live = pairs.filter((p) => p.m.state !== 'fixed')
  if (!live.length) return 'fixed'
  return live.some((p) => p.m.fixed_version) ? 'update' : 'no_fix'
}

const shownIn = (pairs: Pair[], view: View) =>
  view === 'fixed' ? pairs : pairs.filter((p) => p.m.state !== 'fixed')

function packageRow(pairs: Pair[], view: View): ThreatPackage {
  const first = pairs[0].m
  const threats = [...new Map(pairs.map((p) => [p.t.id, p.t])).values()]
  const fixes = [...new Set(pairs.map((p) => p.m.fixed_version).filter(Boolean))].sort()
  const fixable = threats.filter((t) => pairs.some((p) => p.t.id === t.id && p.m.fixed_version))
  const epss = threats.flatMap((t) => (t.epss_percent === null ? [] : [t.epss_percent]))
  const versions = [...new Set(pairs.map((p) => p.m.version))]
  const fixedAt = pairs.flatMap((p) => (p.m.fixed_at ? [p.m.fixed_at] : [])).sort()
  return {
    ecosystem: first.ecosystem,
    name: first.name,
    view,
    code: threats[0].code,
    kind_title: threats[0].kind_title,
    malicious: false,
    version: versions.length === 1 ? versions[0] : '',
    fixed_version: fixes[fixes.length - 1] ?? '',
    advisories: threats.length,
    closes: fixable.length,
    no_fix: threats.length - fixable.length,
    exploited: threats.filter((t) => t.exploited).length,
    may_affect: threats.filter((t) => t.state === 'may_affect').length,
    severity: SEVERITIES.find((s) => threats.some((t) => t.severity === s)) ?? 'unknown',
    severities: Object.fromEntries(
      SEVERITIES.flatMap((s) => {
        const n = threats.filter((t) => t.severity === s).length
        return n ? [[s, n]] : []
      }),
    ),
    epss_percent: epss.length ? Math.max(...epss) : null,
    fix: first.fix,
    fixes: [...new Set(pairs.map((p) => p.m.fix))],
    where: pairs
      .filter((p, i) => pairs.findIndex((x) => x.m.source_id === p.m.source_id) === i)
      .map(({ m }) => ({
        source_type: m.source_type,
        source_id: m.source_id,
        source_name: m.source_name,
        href: m.href,
        version: m.version,
        exposure: m.exposure,
      })),
    exposed_since: pairs.map((p) => p.m.first_seen_at).sort()[0] ?? null,
    fixed_at: view === 'fixed' ? (fixedAt[fixedAt.length - 1] ?? null) : null,
  }
}

const rank = (p: ThreatPackage) =>
  [p.exploited ? 0 : 1, SEVERITIES.indexOf(p.severity), -p.advisories] as const

function page<T>(rows: T[], q: URLSearchParams) {
  const limit = Number(q.get('limit') ?? 50)
  const offset = Number(q.get('offset') ?? 0)
  return { total: rows.length, limit, offset, items: rows.slice(offset, offset + limit) }
}

/** One row per package in a view, the ones to act on first on top. */
export function threatPackages(threats: Threat[], q: URLSearchParams) {
  const view = (q.get('view') ?? 'update') as View
  const picked = [...groups(threats).values()].filter((g) => viewOf(g) === view)
  const rows = picked
    .map((g) => packageRow(shownIn(g, view), view))
    .sort((a, b) => {
      const [x, y] = [rank(a), rank(b)]
      return x[0] - y[0] || x[1] - y[1] || x[2] - y[2] || a.name.localeCompare(b.name)
    })
  const carried = new Set(picked.flatMap((g) => shownIn(g, view).map((p) => p.t.id)))
  return { view, advisories: carried.size, ...page(rows, q) }
}

/** The advisories about one package, worst first. */
export function packageAdvisories(threats: Threat[], q: URLSearchParams) {
  const [ecosystem, name] = [q.get('ecosystem') ?? '', q.get('name') ?? '']
  const pairs = groups(threats).get(`${ecosystem}/${name}`) ?? []
  const view = pairs.length ? viewOf(pairs) : 'fixed'
  const rows: ThreatAdvisory[] = shownIn(pairs, view)
    .map(({ t, m }) => ({
      id: t.id,
      ref: t.ref,
      link: t.link,
      cves: t.cves,
      kind: t.kind,
      state: t.state,
      severity: t.severity,
      exploited: t.exploited,
      exploited_on: t.exploited_on,
      epss_percent: t.epss_percent,
      no_fix: t.no_fix,
      fixed_version: m.fixed_version,
      summary: t.summary,
      text: t.title,
      exposed_since: t.exposed_since,
      first_seen_at: t.first_seen_at,
      fixed_at: t.fixed_at,
    }))
    .sort(
      (a, b) =>
        Number(b.exploited) - Number(a.exploited) ||
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity),
    )
  return { ecosystem, name, view, ...page(rows, q) }
}

/** How many packages each view holds, and the advisories the ones to update carry. */
export function packageCounts(threats: Threat[]): ThreatSummary['packages'] {
  const all = [...groups(threats).values()]
  const count = (view: View) => all.filter((g) => viewOf(g) === view).length
  const carried = new Set(
    all.filter((g) => viewOf(g) === 'update').flatMap((g) => shownIn(g, 'update').map((p) => p.t.id)),
  )
  return {
    update: count('update'),
    no_fix: count('no_fix'),
    fixed: count('fixed'),
    update_advisories: carried.size,
  }
}
