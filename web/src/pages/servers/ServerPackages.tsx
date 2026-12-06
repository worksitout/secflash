// A server's full package list, with its open threats: search, filter chips and Load more, in the
// Inventory table. Only the box SecFlash runs on has one: no agent reads other servers from inside.
// Uses: api/hooks-inventory, components/inventory/InventoryTable, EmptyState, QueryError, skeletons,
// ui/chip-tabs, ui/search. Used by: InventoryParts (PackagesPart).
import { useState } from 'react'
import { type PackageFilter, useServerPackages } from '@/api/hooks-inventory'
import { StateNote } from '@/components/EmptyState'
import { InventoryTable, MONO, ThreatCell } from '@/components/inventory/InventoryTable'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { SearchInput } from '@/components/ui/search'
import { LoadMoreFooter } from '@/components/ListFooter'
import { LIST_ROWS } from '@/lib/pageSize'

export function ServerPackages({ serverId }: { serverId: number }) {
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState<PackageFilter>('all')
  const query = useServerPackages(serverId, q, filter)
  const pages = query.data?.pages
  const first = pages?.[0]
  if (query.isError) return <QueryError query={query} what="the packages" />
  if (!pages || !first) return <CardSkeleton lines={6} />
  if (first.counts.all === 0 && q === '' && filter === 'all') return null
  const rows = pages.flatMap((p) => p.items)
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-4">
        <SearchInput
          className="w-72"
          value={q}
          onChange={setQ}
          label="Search packages"
          placeholder="Search"
        />
        <ChipTabs
          label="Show"
          value={filter}
          onChange={(v) => setFilter(v as PackageFilter)}
          tabs={[
            { value: 'all', label: 'All', count: first.counts.all },
            { value: 'threat', label: 'Has a threat', count: first.counts.threat },
          ]}
        />
      </div>
      {rows.length === 0 ? (
        <StateNote tone="neutral">No packages match.</StateNote>
      ) : (
        <>
          <InventoryTable
            label="Packages"
            head={['Package', 'Version', 'Threat']}
            rows={rows.map((row) => [
              <span key="name" className="font-mono text-sm">
                {row.name}
              </span>,
              <span key="version" className={MONO}>
                {row.version}
              </span>,
              <ThreatCell key="threat" threats={row.threats} />,
            ])}
            footer={
              <LoadMoreFooter
                rows={LIST_ROWS.inventory}
                shown={rows.length}
                total={first.total}
                more={query.hasNextPage}
                busy={query.isFetchingNextPage}
                onMore={() => void query.fetchNextPage()}
              />
            }
          />
        </>
      )}
    </div>
  )
}
