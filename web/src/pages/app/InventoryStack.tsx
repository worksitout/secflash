// Inventory's Tech stack: what the app is built with, grouped by kind in a fixed reading order
// (language, framework, database, AI, hosting, firewall, certificates, email, error tracking;
// lib/kinds STACK_ORDER), not in the order found. A kind is named once on the left with its icon in
// the kind's colour; each thing found has its logo, and says how we know on the right.
// Uses: api/hooks-inventory (type), components/Logo, lib/kinds. Used by: InventoryLists (StackTab).
import { Boxes } from 'lucide-react'
import type { InventoryLists } from '@/api/hooks-inventory'
import { Logo } from '@/components/Logo'
import { KINDS, type KindName, STACK_ORDER, TONE_TEXT } from '@/lib/kinds'
import { cn } from '@/lib/utils'

type Row = InventoryLists['stack'][number]

interface Group {
  what: string
  kind: KindName | null
  rows: Row[]
}

/** The rows by kind, known kinds first in STACK_ORDER, then any other in the order found. */
export function stackGroups(rows: Row[]): Group[] {
  const known = new Map(STACK_ORDER)
  const order = [...STACK_ORDER.map(([what]) => what)]
  for (const r of rows) if (!order.includes(r.what)) order.push(r.what)
  return order
    .map((what) => ({
      what,
      kind: known.get(what) ?? null,
      rows: rows.filter((r) => r.what === what),
    }))
    .filter((g) => g.rows.length > 0)
}

export function StackList({ rows }: { rows: Row[] }) {
  return (
    <div aria-label="Tech stack" role="list" className="surface rounded-lg border border-line">
      {stackGroups(rows).map((g) => {
        const kind = g.kind ? KINDS[g.kind] : null
        const Icon = kind?.icon ?? Boxes
        return (
          <section
            key={g.what}
            role="listitem"
            aria-label={g.what}
            className="grid grid-cols-[13rem_minmax(0,1fr)] gap-x-6 border-b border-line px-5 py-3.5 last:border-0"
          >
            <h3 className="flex h-8 items-center gap-2.5 font-sans text-body font-medium text-muted">
              <Icon
                className={cn('size-4 shrink-0', kind ? TONE_TEXT[kind.tone] : 'text-muted')}
                aria-hidden
              />
              {g.what}
            </h3>
            <ul className="grid gap-2">
              {g.rows.map((r) => (
                <li key={r.found} className="flex min-w-0 items-center gap-3">
                  <Logo name={r.found} kind={g.kind ?? undefined} />
                  <span className="min-w-0 flex-1 truncate text-title font-medium">{r.found}</span>
                  <span className="shrink-0 text-meta text-muted">{r.how}</span>
                </li>
              ))}
            </ul>
          </section>
        )
      })}
    </div>
  )
}
