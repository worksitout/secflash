// "Compared with <parent>" on a preview's report, in the What changed look (a section heading,
// columns split by thin rules on one card): the issues the preview has that its parent
// app doesn't (matched by check and path, ignoring the host) and the ones only the parent has. An
// open preview issue jumps to its row; a parent issue opens its issue page. Before the parent has a
// finished report it says every preview issue counts as new.
// Uses: lucide-react, react-router, report/Changes (ChangeColumn), report/util, src/api/report.
// Used by: report/ReportBottom.
import { CircleMinus, CirclePlus } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import type { ChangeItem, CompareItem, ParentCompare, ReportData } from '@/api/report'
import { ChangeColumn } from './Changes'
import { allRows } from './util'

/** A compare line in the What changed column's shape, with the row key it can jump to. */
function asChange(i: CompareItem, keys: Map<number, string>): ChangeItem {
  return {
    code: i.code ?? '',
    title: i.title,
    finding_id: i.finding_id,
    key: keys.get(i.finding_id),
  }
}

export function ParentCompareBlock({
  c,
  r,
  onJump,
}: {
  c: ParentCompare
  r: ReportData
  onJump?: (key: string) => void
}) {
  // Row keys by finding id, so a preview issue jumps to its row in this report.
  const { rows, keys } = useMemo(() => {
    const keys = new Map<number, string>()
    const rows = new Set<string>()
    for (const { row } of allRows(r)) {
      rows.add(row.key)
      for (const id of row.finding_ids ?? []) keys.set(id, row.key)
    }
    return { rows, keys }
  }, [r])
  const mine = c.new_vs_parent.map((i) => asChange(i, keys))
  const theirs = c.only_on_parent.map((i) => asChange(i, new Map()))
  return (
    <section aria-labelledby="vs-parent" data-parent-compare>
      <div className="mb-2.5 flex items-baseline gap-2.5">
        <h2 id="vs-parent" className="text-base">
          Compared with {c.parent_name}
        </h2>
        {c.parent_scan_id !== null ? (
          <Link to={`/reports/${c.parent_scan_id}`} className="text-[0.8125rem]">
            Its newest report
          </Link>
        ) : (
          <span className="text-[0.8125rem] text-muted">
            No finished report yet, so every issue here counts as new.
          </span>
        )}
      </div>
      <div className="surface grid grid-cols-2 divide-x divide-line rounded-lg border border-line px-[18px] py-4">
        <ChangeColumn
          title="Only on this preview"
          items={mine}
          Icon={CirclePlus}
          tone="text-medium"
          empty={`Nothing ${c.parent_name} doesn’t have too.`}
          rows={rows}
          onJump={onJump}
        />
        <ChangeColumn
          title={`Only on ${c.parent_name}`}
          items={theirs}
          Icon={CircleMinus}
          tone="text-ok"
          empty="Nothing."
          rows={new Set()}
        />
      </div>
    </section>
  )
}
