// FindingKind: one row for every finding of one kind in an account ("Any user can run a privileged
// function", "142 functions", the worst severity). It lines up with the finding rows around it
// and opens in place: the findings themselves, each the row it always was (its panel, Mark as
// expected), a page at a time with the Load more strip under them. The ID chip opens the code.
// Uses: findingKinds, loadMore, IssueLine (SeverityWord, RowTag), ResultRow, report/Codes,
// lucide-react, lib/utils. Used by: ProviderDetail.
import { ChevronDown } from 'lucide-react'
import { useId, useState } from 'react'
import { RowTag, SeverityWord } from '@/components/IssueLine'
import { CodeChip } from '@/components/report/Codes'
import { ResultRow, resultKey } from '@/components/ResultRow'
import { cn } from '@/lib/utils'
import { type KindRow, kindCount } from './findingKinds'
import { useLoadMore } from '@/components/useLoadMore'

function KindItems({ id, scope, row }: { id: string; scope: string; row: KindRow }) {
  const { shown, footer } = useLoadMore(row.items, true)
  return (
    <div id={id} role="group" aria-label={row.name} className="border-t border-line">
      <div className="divide-y divide-line">
        {shown.map((f) => (
          <ResultRow key={resultKey(f)} scope={scope} item={f} />
        ))}
      </div>
      {footer}
    </div>
  )
}

export function FindingKind({
  scope,
  row,
}: {
  /** "cloud:<provider>": what a mark on one of its findings goes by. */
  scope: string
  row: KindRow
}) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const toggle = () => setOpen((o) => !o)
  return (
    <div>
      <div
        data-kind-row
        // Like a finding's row, it answers a click anywhere; the chip and the button handle theirs.
        onClick={(e) => {
          if (!(e.target as HTMLElement).closest('a, button')) toggle()
        }}
        className={cn('flex cursor-pointer items-center pl-5 hover:bg-hover', open && 'bg-raised')}
      >
        <span className="w-[5.75rem] shrink-0">{row.code && <CodeChip code={row.code} />}</span>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={open ? id : undefined}
          onClick={toggle}
          className="grid min-w-0 flex-1 cursor-pointer grid-cols-[minmax(0,1fr)_minmax(0,34%)_6.25rem] items-center gap-4 py-2.5 text-left"
        >
          <span className="flex min-w-0 items-center gap-2">
            <span title={row.name} className="min-w-0 truncate text-sm font-medium text-fg">
              {row.name}
            </span>
            <RowTag>{kindCount(row)}</RowTag>
          </span>
          <span title={row.where} className="min-w-0 truncate font-mono text-xs text-muted">
            {row.where}
          </span>
          <SeverityWord severity={row.severity} />
        </button>
        <span className="flex w-11 shrink-0 items-center justify-center text-muted">
          <ChevronDown aria-hidden className={cn('size-4', open && 'rotate-180')} />
        </span>
      </div>
      {open && <KindItems id={id} scope={scope} row={row} />}
    </div>
  )
}
