// The Inventory look, shared by an app's and a server's page: one plain table on a card surface,
// tab labels with a count and the threat cell (code, severity, fixed version). `footer` is the
// table's last strip (ListFooter's Load more).
// Uses: api/hooks-inventory (type), report/Codes (CodeChip), SeverityBadge, ui/tabs,
// pages/monitoring/threatText (threatBadge), lib/utils.
// Used by: pages/app (InventoryPage, InventoryDependencies, InventoryLists),
// pages/servers (InventoryParts, ServerInventory, ServerPackages).
import type { ReactNode } from 'react'
import type { PackageThreat } from '@/api/hooks-inventory'
import { CodeChip } from '@/components/report/Codes'
import { SeverityBadge } from '@/components/SeverityBadge'

import { TabsTrigger } from '@/components/ui/tabs'
import { cn } from '@/lib/utils'
import { threatBadge } from '@/pages/monitoring/threatText'

export const MONO = 'font-mono text-xs'

export function InventoryTable({
  label,
  head,
  rows,
  footer,
}: {
  /** The table's accessible name. */
  label: string
  head: string[]
  rows: ReactNode[][]
  footer?: ReactNode
}) {
  return (
    <div className="surface overflow-x-auto rounded-lg border border-line bg-card">
      <table aria-label={label} className="w-full text-left text-table">
        <thead className="text-meta text-muted">
          <tr className="border-b border-line">
            {head.map((h) => (
              <th key={h} scope="col" className="px-5 py-2.5 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((cells, i) => (
            <tr key={i} className="border-b border-line last:border-0">
              {cells.map((cell, j) => (
                <td key={j} className={cn('px-5 py-3 align-top', j === 0 && 'font-medium text-fg')}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {footer}
    </div>
  )
}

export function Muted({ children }: { children: ReactNode }) {
  return <span className="text-muted">{children}</span>
}

export function CountTab({
  value,
  label,
  count,
}: {
  value: string
  label: string
  count?: number
}) {
  return (
    <TabsTrigger value={value} className="inline-flex items-center gap-2">
      {label}
      {/* The space keeps the accessible name "Domains 4", not "Domains4". */}
      {count !== undefined && ' '}
      {count !== undefined && <span className="font-mono text-xs text-muted">{count}</span>}
    </TabsTrigger>
  )
}

/** The worst threat with its fixed version; the rest as a count. "None" when there are none. */
export function ThreatCell({ threats }: { threats: PackageThreat[] }) {
  const [worst, ...rest] = threats
  if (!worst) return <Muted>None</Muted>
  return (
    <span className="flex flex-wrap items-center gap-2">
      <CodeChip code={worst.code} />
      <SeverityBadge severity={threatBadge(worst.severity)} />
      <span className={cn(MONO, 'text-muted')}>
        {worst.fixed_version ? `Fixed in ${worst.fixed_version}` : 'No fix yet'}
      </span>
      {rest.length > 0 && <span className="text-xs text-muted">and {rest.length} more</span>}
    </span>
  )
}


