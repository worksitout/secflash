// The short tabs of an app's Inventory: Tech stack, Domains, API endpoints and Third parties. Each
// row says how we know; a list with no data says which report fills it. Domains has two views of
// the same names: the attack surface map (first) and the table, where names that appeared after
// the domain's first list are marked New with the day they were first seen, and All / New filters
// them (?show=new, the New subdomain alert's link). API endpoints and Third parties
// say when the site's firewall blocked the newest page visit (VisitBlocked): an empty list is then
// "couldn't check", and rows shown are from the last visit that got through.
// Uses: api/hooks-inventory (type), components/inventory/InventoryTable, EmptyState, IssueLine
// (RowTag), NewScanDialog, report/Codes (CodeChip), ui/chip-tabs, SurfaceMap, InventoryStack, Logo,
// lib/utils, lucide-react. Used by: InventoryPage,
// ThirdParties.
import { Boxes, Cable, Globe, type LucideIcon, Share2 } from 'lucide-react'
import type { InventoryLists as Lists } from '@/api/hooks-inventory'
import { EmptyState } from '@/components/EmptyState'
import { RowTag } from '@/components/IssueLine'
import { Logo } from '@/components/Logo'
import { InventoryTable, MONO, Muted } from '@/components/inventory/InventoryTable'
import { NewScanButton } from '@/components/NewScanDialog'
import { CodeChip } from '@/components/report/Codes'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { type VisitBlock, VisitBlocked } from '@/components/VisitBlocked'
import { dateOnly } from '@/lib/utils'
import { StackList } from './InventoryStack'
import { SurfaceMap } from './SurfaceMap'

function Empty({
  appId,
  icon,
  title,
  text,
}: {
  appId: number
  icon: LucideIcon
  title: string
  text: string
}) {
  return (
    <EmptyState icon={icon} title={title} text={text} action={<NewScanButton appId={appId} />} />
  )
}

const orNotRead = (value: string) => value || <Muted>Not read</Muted>

export function StackTab({ appId, rows }: { appId: number; rows: Lists['stack'] }) {
  if (!rows.length)
    return (
      <Empty
        appId={appId}
        icon={Boxes}
        title="Nothing found yet"
        text="Any report fills this: the code scan reads your packages, and the website checks read your headers, certificate and scripts."
      />
    )
  return <StackList rows={rows} />
}

export type DomainsView = 'map' | 'table'
export type DomainsShow = 'all' | 'new'

/** Domains: the Map / Table switch over the same names, the map first. The table has All / New
 * once a name is new (or a link asked for the new ones). */
export function DomainsTab({
  appId,
  rows,
  view,
  onView,
  show = 'all',
  onShow,
}: {
  appId: number
  rows: Lists['domains']
  view: DomainsView
  onView: (view: DomainsView) => void
  show?: DomainsShow
  onShow?: (show: DomainsShow) => void
}) {
  const fresh = rows.filter((r) => r.new)
  const filter = view === 'table' && (fresh.length > 0 || show === 'new')
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-6">
        <ChipTabs
          label="View"
          value={view}
          onChange={(v) => onView(v as DomainsView)}
          tabs={[
            { value: 'map', label: 'Map' },
            { value: 'table', label: 'Table' },
          ]}
        />
        {filter && (
          <ChipTabs
            label="Show"
            value={show}
            onChange={(v) => onShow?.(v as DomainsShow)}
            tabs={[
              { value: 'all', label: 'All', count: rows.length },
              { value: 'new', label: 'New', count: fresh.length },
            ]}
          />
        )}
      </div>
      {view === 'map' ? (
        <SurfaceMap appId={appId} />
      ) : (
        <DomainsTable appId={appId} rows={rows} onlyNew={show === 'new'} />
      )}
    </div>
  )
}

/** The address, and for a name that appeared after the domain's first list: New and the day. */
function AddressCell({ row }: { row: Lists['domains'][number] }) {
  return (
    <span className="grid gap-1">
      <span className={MONO}>{row.address}</span>
      {row.new && (
        <span className="flex flex-wrap items-center gap-2">
          <RowTag>New</RowTag>
          <span className="text-meta font-normal text-muted">
            First seen {dateOnly(row.first_seen)}
          </span>
        </span>
      )}
    </span>
  )
}

function DomainsTable({
  appId,
  rows: all,
  onlyNew,
}: {
  appId: number
  rows: Lists['domains']
  onlyNew: boolean
}) {
  const rows = onlyNew ? all.filter((r) => r.new) : all
  if (onlyNew && !rows.length)
    return (
      <EmptyState
        icon={Globe}
        title="No new names"
        text="A name that shows up under your domain after its first list is marked New for 30 days."
      />
    )
  if (!rows.length)
    return (
      <Empty
        appId={appId}
        icon={Globe}
        title="No domains listed yet"
        text="A report with the attack surface check lists every name certificate logs hold for your domain. Any website report adds this app's own address."
      />
    )
  return (
    <InventoryTable
      label="Domains"
      head={['Address', 'State', 'Points at', 'Goes through', 'Certificate', 'How we know']}
      rows={rows.map((r) => [
        <AddressCell key="address" row={r} />,
        <span key="state" className="flex flex-wrap items-center gap-2">
          {r.state}
          {r.code && <CodeChip code={r.code} />}
        </span>,
        r.points_at ? (
          <span key="points" className={MONO}>
            {r.points_at}
          </span>
        ) : (
          <Muted key="points">Not read</Muted>
        ),
        orNotRead(r.through),
        <span key="cert" className="whitespace-nowrap">
          {orNotRead(r.certificate)}
        </span>,
        <Muted key="how">{r.how}</Muted>,
      ])}
    />
  )
}

export function EndpointsTab({
  appId,
  rows,
  block,
}: {
  appId: number
  rows: Lists['endpoints']
  /** The site's firewall blocked the newest page visit: the live rows are older, or missing. */
  block?: VisitBlock | null
}) {
  if (!rows.length && block) return <VisitBlocked block={block} />
  if (!rows.length)
    return (
      <Empty
        appId={appId}
        icon={Cable}
        title="No API endpoints listed yet"
        text="A report with the page visit lists the API calls your pages make and the ones your JavaScript names."
      />
    )
  return (
    <div className="grid gap-4">
      <VisitBlocked block={block} shown="The rows from the live site are" />
      <InventoryTable
        label="API endpoints"
        head={['Method', 'Path', 'Access', 'Found in']}
        rows={rows.map((r) => [
          <span key="method" className={MONO}>
            {r.method}
          </span>,
          <span key="path" className={MONO}>
            {r.path}
          </span>,
          r.access,
          <Muted key="found">{r.found_in}</Muted>,
        ])}
      />
    </div>
  )
}

export function ThirdPartiesTab({
  appId,
  rows,
  block,
}: {
  appId: number
  rows: Lists['third_parties']
  block?: VisitBlock | null
}) {
  if (!rows.length && block) return <VisitBlocked block={block} />
  if (!rows.length)
    return (
      <Empty
        appId={appId}
        icon={Share2}
        title="No third parties listed yet"
        text="A report with the page visit lists every outside company your pages talk to."
      />
    )
  return (
    <div className="grid gap-4">
      <VisitBlocked block={block} shown="These rows are" />
      <InventoryTable
        label="Third parties"
        head={['Service', 'What for', 'Data it gets', 'Where', 'Note', 'How we know']}
        rows={rows.map((r) => [
          <span key="service" className="flex items-center gap-2.5">
            <Logo name={r.service} kind="thirdParty" size="sm" />
            {r.service}
          </span>,
          r.what,
          r.data || <Muted>Not read</Muted>,
          r.where,
          r.note || <Muted>None</Muted>,
          <Muted key="how">{r.how}</Muted>,
        ])}
      />
    </div>
  )
}
