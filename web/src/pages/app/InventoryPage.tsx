// InventoryPage (/apps/:id/inventory): what the app is made of, as plain lists in a second sidebar
// (SectionNav) with counts: Dependencies, Tech stack, AI, Domains, API endpoints, Routes and Third
// parties. AI and Routes show once a code scan found something for them. Built from what reports
// already stored. The open list lives in ?tab=, so a link or a reload keeps it. Domains opens on
// the attack surface map and Third parties on the visitor data map, each at the page's full width;
// their Map / Table switch lives in ?view=, and the Domains table's All / New in ?show=.
// Uses: api/hooks-inventory, InventoryDependencies, InventoryLists, InventoryAi, InventoryRoutes,
// ThirdParties, PageHeader, QueryError, SectionNav, skeletons, lib/utils, AppLayout.
// Used by: src/App.tsx routes.
import { useSearchParams } from 'react-router'
import { useInventoryLists } from '@/api/hooks-inventory'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { SIDE_WIDTH, SectionLayout, SectionNav } from '@/components/SectionNav'
import { CardSkeleton } from '@/components/skeletons'
import { cn } from '@/lib/utils'
import { useAppContext } from './AppLayout'
import { InventoryAi } from './InventoryAi'
import { InventoryDependencies } from './InventoryDependencies'
import { InventoryRoutes } from './InventoryRoutes'
import {
  DomainsTab,
  type DomainsShow,
  type DomainsView,
  EndpointsTab,
  StackTab,
} from './InventoryLists'
import { ThirdParties, viewOf } from './ThirdParties'
import { appLabel } from '@/components/AppAddress'

const TABS = ['dependencies', 'stack', 'ai', 'domains', 'endpoints', 'routes', 'third-parties']

export default function InventoryPage() {
  const app = useAppContext()
  const lists = useInventoryLists(app.id)
  const [params, setParams] = useSearchParams()
  const asked = params.get('tab') ?? ''
  const data = lists.data
  // AI and Routes are entries only once a code scan found something for them.
  const shown = TABS.filter(
    (t) => (t !== 'ai' || (data?.ai ?? 0) > 0) && (t !== 'routes' || (data?.routes ?? 0) > 0),
  )
  const tab = shown.includes(asked) ? asked : TABS[0]
  const view: DomainsView = params.get('view') === 'table' ? 'table' : 'map'
  const show: DomainsShow = params.get('show') === 'new' ? 'new' : 'all'
  // A map takes the page's full width; the lists keep the reading width.
  const wide =
    (tab === 'domains' && view === 'map') ||
    (tab === 'third-parties' && viewOf(params.get('view')) === 'map')
  // A list is a place, so Back returns to the one before.
  const pick = (v: string) => setParams({ tab: v })
  return (
    <div className={cn(!wide && SIDE_WIDTH)}>
      <PageHeader title="Inventory" subtitle={appLabel(app)} />
      {lists.isError && <QueryError query={lists} what="the inventory" />}
      {lists.isLoading && <CardSkeleton lines={6} />}
      {data && (
        <SectionLayout
          nav={
            <SectionNav
              label="Inventory"
              active={tab}
              onPick={pick}
              groups={[
                {
                  items: [
                    { id: 'dependencies', label: 'Dependencies', count: data.dependencies },
                    { id: 'stack', label: 'Tech stack', count: data.stack.length },
                    { id: 'ai', label: 'AI', count: data.ai },
                    { id: 'domains', label: 'Domains', count: data.domains.length },
                    { id: 'endpoints', label: 'API endpoints', count: data.endpoints.length },
                    { id: 'routes', label: 'Routes', count: data.routes },
                    {
                      id: 'third-parties',
                      label: 'Third parties',
                      count: data.third_parties.length,
                    },
                  ].filter((i) => shown.includes(i.id)),
                },
              ]}
            />
          }
        >
          {tab === 'dependencies' && (
            <InventoryDependencies appId={app.id} preview={app.parent_id != null} />
          )}
          {tab === 'stack' && <StackTab appId={app.id} rows={data.stack} />}
          {tab === 'ai' && <InventoryAi appId={app.id} />}
          {tab === 'domains' && (
            <DomainsTab
              appId={app.id}
              rows={data.domains}
              view={view}
              onView={(v) => setParams({ tab: 'domains', view: v }, { replace: true })}
              show={show}
              onShow={(v) =>
                setParams(
                  { tab: 'domains', view: 'table', ...(v === 'new' ? { show: v } : {}) },
                  { replace: true },
                )
              }
            />
          )}
          {tab === 'endpoints' && (
            <EndpointsTab appId={app.id} rows={data.endpoints} block={data.visit_block} />
          )}
          {tab === 'routes' && <InventoryRoutes appId={app.id} />}
          {tab === 'third-parties' && (
            <ThirdParties appId={app.id} rows={data.third_parties} block={data.visit_block} />
          )}
        </SectionLayout>
      )}
    </div>
  )
}
