// Test that the page groups an account's findings into the rows the server counts: kindRows on the
// fixture tests/test_cloud_kinds.py also reads (the server's kind_rows), so the Cloud heading's
// "to fix" and the cards can't drift apart.
// Uses: vitest, findingKinds, kindRows.fixture.json. Used by: `pnpm test`.
import type { CloudFinding } from '@/api/hooks-cloud'
import { isKind, kindRows } from './findingKinds'
import fixture from './kindRows.fixture.json'

describe('kindRows and the server’s kind_rows', () => {
  const rows = kindRows(fixture.findings as CloudFinding[])
  const counted = rows.map((row) => ({
    count: isKind(row) ? row.items.length : 1,
    severity: row.severity,
  }))

  it('gives the rows of the shared fixture, worst first', () => {
    const rank = (s: string) => ['critical', 'medium', 'info'].indexOf(s)
    const sorted = [...counted].sort(
      (a, b) => rank(a.severity) - rank(b.severity) || b.count - a.count,
    )
    expect(sorted).toEqual(fixture.rows)
  })

  it('has as many rows to fix as the heading counts', () => {
    const toFix = counted.filter((r) => r.severity === 'critical' || r.severity === 'medium')
    expect(toFix).toHaveLength(fixture.to_fix)
  })
})
