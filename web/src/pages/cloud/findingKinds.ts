// findingKinds: an account's findings as the rows its card lists. Findings the API gives the same
// `kind` become one row (the kind's name, how many, the worst severity among them, the project
// they sit in); a kind with one finding, and a finding with no kind, stays the row it was. Rows
// are worst first, and rows of one severity keep the order the API sent them in.
// Uses: hooks-cloud (types). Used by: ProviderDetail, FindingKind.
import type { CloudFinding } from '@/api/hooks-cloud'

export type KindRow = {
  kind: string
  name: string
  /** What one of them is, in the plural ("functions"); empty when the API doesn't say. */
  unit: string
  /** The project they all sit in ("supabase:Shop"), or empty. */
  where: string
  code: string
  /** The worst among its findings. */
  severity: string
  items: CloudFinding[]
}
export type FindingRow = CloudFinding | KindRow

const RANK: Record<string, number> = { critical: 0, medium: 1, info: 2 }
const rank = (severity: string) => RANK[severity] ?? 3

export const isKind = (row: FindingRow): row is KindRow => 'items' in row

/** "142 functions", or "3 findings" for a kind whose unit isn't known. */
export const kindCount = (row: KindRow) => `${row.items.length} ${row.unit || 'findings'}`

export function kindRows(findings: CloudFinding[]): FindingRow[] {
  const groups = new Map<string, CloudFinding[]>()
  findings.forEach((f, n) => {
    // No kind (an unknown check, or an API older than the page): a group of its own.
    const key = f.kind && f.kind_name ? f.kind : `#${n}`
    groups.set(key, [...(groups.get(key) ?? []), f])
  })
  const rows = [...groups.values()].map((items): FindingRow => {
    const [first] = items
    if (items.length === 1) return first
    const sorted = [...items].sort((a, b) => rank(a.severity) - rank(b.severity))
    return {
      kind: first.kind ?? '',
      name: first.kind_name ?? '',
      unit: first.kind_unit ?? '',
      where: first.kind_where ?? '',
      code: first.code,
      severity: sorted[0].severity,
      items: sorted,
    }
  })
  return rows.sort((a, b) => rank(a.severity) - rank(b.severity))
}
