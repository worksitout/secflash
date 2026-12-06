// The Third parties tab of an app's Inventory: a Map / Table switch (kept in ?view=, the map
// first). The map is the visitor data map; the table is the plain list of companies, with the kinds
// of data each one gets from the same map.
// Uses: react-router, api/hooks-inventory (useDataMap), ui/chip-tabs, QueryError, skeletons,
// DataMapView, InventoryLists (ThirdPartiesTab). Used by: InventoryPage.
import { useSearchParams } from 'react-router'
import { type InventoryLists, useDataMap } from '@/api/hooks-inventory'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { DataMapView } from './DataMapView'
import { ThirdPartiesTab } from './InventoryLists'

export type ThirdPartiesView = 'map' | 'table'

/** The view a ?view= value asks for: the map unless it says table. */
export const viewOf = (asked: string | null): ThirdPartiesView =>
  asked === 'table' ? 'table' : 'map'

export function ThirdParties({
  appId,
  rows,
  block,
}: {
  appId: number
  rows: InventoryLists['third_parties']
  /** The site's firewall blocked the newest page visit. */
  block?: InventoryLists['visit_block']
}) {
  const [params, setParams] = useSearchParams()
  const view = viewOf(params.get('view'))
  const map = useDataMap(appId, view === 'map')
  const switcher = (
    <ChipTabs
      label="View"
      value={view}
      onChange={(v) => {
        const next = new URLSearchParams(params)
        next.set('view', v)
        setParams(next, { replace: true })
      }}
      tabs={[
        { value: 'map', label: 'Map' },
        { value: 'table', label: 'Table' },
      ]}
    />
  )
  if (view === 'table')
    return (
      <div className="space-y-4">
        {switcher}
        <ThirdPartiesTab appId={appId} rows={rows} block={block} />
      </div>
    )
  if (map.isError)
    return (
      <div className="space-y-4">
        {switcher}
        <QueryError query={map} what="the data map" />
      </div>
    )
  if (!map.data)
    return (
      <div className="space-y-4">
        {switcher}
        <CardSkeleton lines={8} />
      </div>
    )
  return <DataMapView appId={appId} map={map.data} switcher={switcher} />
}
