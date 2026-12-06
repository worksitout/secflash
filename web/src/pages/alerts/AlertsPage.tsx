// AlertsPage (/alerts): the feed of what fired (kind, app, message, time, seen, delivery per
// channel; the same alert again within a day is one row saying how many times and when last),
// mark one seen on click, tick some (or all shown) and Mark seen, mark all seen (what the list
// shows), the one "Send test alert" button for admins, an Integrations button (opens the pop-up on
// its Alert channels category), and a link to the same place when delivery is not set up. Filters
// (kind, app, unseen only) live in the URL; the list follows the project switcher and loads 25 at
// a time with Load more. A critical alert that was sent again says how often. Admins get a second
// sidebar (SectionNav) with two more places: What to alert on (the switch for "still open"
// reminders, ReminderSwitch, and "Send a test alert every N days", TestAlertSwitch; then
// ChannelLine, which channels are connected, and AlertTopics) and Message text (MessageTexts: the
// words of every alert). The place lives in the URL (?tab=topics, ?tab=texts); the feed's entry
// counts the unseen alerts.
// Uses: Ago, hooks-alerts, hooks.useMe, hooks.useApps, lib/alertFilters, BulkBar, lib/useSelection,
// SendTestAlertButton, SeverityDot, ClearFilters, EmptyState, QueryError, LiveRegion (the result
// count), lib/alertKinds, lib/alertDelivery, lib/integrations, IntegrationsLink, AlertTopics,
// MessageTexts, ReminderSwitch, TestAlertSwitch, SectionNav.
// Used by: src/App.tsx routes.
import { Bell, CheckCheck, PlugZap, SearchX } from 'lucide-react'
import { useMemo } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { useApps, useMe } from '@/api/hooks'
import {
  useAlertKinds,
  useAlertPages,
  useMarkAllSeen,
  useMarkManySeen,
  useMarkSeen,
  useUnseenCount,
} from '@/api/hooks-alerts'
import type { Alert } from '@/api/types'
import { BulkBar, SelectBox } from '@/components/BulkBar'
import { ClearFilters } from '@/components/ClearFilters'
import { EmptyState } from '@/components/EmptyState'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { LiveRegion, countText } from '@/components/LiveRegion'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { SIDE_WIDTH, SectionLayout, SectionNav } from '@/components/SectionNav'
import { SendTestAlertButton } from '@/components/SendTestAlertButton'
import { SeverityDot } from '@/components/SeverityBadge'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Ago } from '@/components/Ago'
import { deliveryText } from '@/lib/alertDelivery'
import {
  type AlertFilterState,
  alertQuery,
  isAlertFiltered,
  readAlertFilters,
  writeAlertFilters,
} from '@/lib/alertFilters'
import { KIND_SEVERITY, kindLabel } from '@/lib/alertKinds'
import { useSelection } from '@/lib/useSelection'
import { cn, errorText } from '@/lib/utils'
import { LoadMoreFooter } from '@/components/ListFooter'
import { LIST_ROWS } from '@/lib/pageSize'
import { CHANNELS_CATEGORY } from '@/lib/integrations'
import { AlertTopics } from './AlertTopics'
import { ChannelLine } from './ChannelLine'
import { MessageTexts } from './MessageTexts'
import { ReminderSwitch } from './ReminderSwitch'
import { TestAlertSwitch } from './TestAlertSwitch'

function AlertRow({
  alert,
  checked,
  onSelect,
}: {
  alert: Alert
  checked: boolean
  onSelect: () => void
}) {
  const seen = useMarkSeen()
  const navigate = useNavigate()
  const unseen = alert.seen_at === null
  const target = alert.finding_id
    ? `/issues/${alert.finding_id}`
    : alert.app_id
      ? `/apps/${alert.app_id}/overview`
      : null
  const delivery = deliveryText(alert.delivery)

  function open() {
    if (unseen) seen.mutate(alert.id, { onError: (e) => toast.error(errorText(e)) })
    if (target) void navigate(target)
  }

  return (
    <div
      className={cn(
        'flex items-center border-b border-line last:border-b-0 hover:bg-raised',
        checked && 'bg-raised',
      )}
    >
      <div className="flex items-center self-stretch pr-4 pl-5">
        <SelectBox checked={checked} onChange={onSelect} label={`Select ${alert.title}`} />
      </div>
      <button
        type="button"
        onClick={open}
        className="flex min-w-0 flex-1 cursor-pointer items-center gap-4 py-3 pr-5 text-left"
      >
        <span className="inline-flex w-44 shrink-0 items-center gap-2 text-sm">
          <SeverityDot severity={KIND_SEVERITY[alert.kind] ?? 'info'} />
          {kindLabel(alert.kind)}
        </span>
        <span className="min-w-0 flex-1">
          <span className={unseen ? 'block truncate font-semibold' : 'block truncate'}>
            {alert.title}
            {alert.repeats > 1 && (
              <span className="ml-2 text-xs font-normal text-muted">
                {alert.repeats} times, last <Ago iso={alert.last_seen_at} />
              </span>
            )}
            {!!alert.resends && (
              <span className="ml-2 text-xs font-normal text-muted">
                sent again {alert.resends === 1 ? 'once' : `${alert.resends} times`}, not opened
              </span>
            )}
          </span>
          {alert.message && (
            <span className="block truncate text-xs text-muted">{alert.message}</span>
          )}
        </span>
        {delivery && <span className="w-40 shrink-0 text-xs text-muted">{delivery}</span>}
        <span className="w-20 shrink-0 text-xs">
          {unseen ? (
            <span className="rounded-full bg-brand px-2 py-0.5 font-medium text-brand-ink">
              New
            </span>
          ) : (
            <span className="text-muted">Seen</span>
          )}
        </span>
        <span className="w-28 shrink-0 text-right text-xs text-muted">
          <Ago iso={alert.at} />
        </span>
      </button>
    </div>
  )
}

export default function AlertsPage() {
  const [params, setParams] = useSearchParams()
  const filters = readAlertFilters(params)
  const query = alertQuery(filters)
  const alerts = useAlertPages(query)
  const apps = useApps()
  const kinds = useAlertKinds()
  const markAll = useMarkAllSeen()
  const markMany = useMarkManySeen()
  const admin = useMe().data?.is_admin === true
  const pages = alerts.data?.pages
  const rows = useMemo(() => pages?.flat() ?? [], [pages])
  const unseen = rows.filter((a) => a.seen_at === null).length
  const filtered = isAlertFiltered(filters)
  const update = (patch: Partial<AlertFilterState>) =>
    setParams(writeAlertFilters({ ...filters, ...patch }), { replace: true })
  const clear = () => setParams({}, { replace: true })
  const ids = useMemo(() => rows.map((a) => a.id), [rows])
  const selection = useSelection(ids)
  const pickedUnseen = rows.filter((a) => selection.has(a.id) && a.seen_at === null).length
  const asked = params.get('tab')
  const tab = admin && (asked === 'topics' || asked === 'texts') ? asked : 'feed'
  const unseenTotal = useUnseenCount().data
  // A place: Back returns to the one before.
  const pickTab = (next: string) => {
    const out = new URLSearchParams(params)
    if (next === 'topics' || next === 'texts') out.set('tab', next)
    else out.delete('tab')
    setParams(out)
  }

  return (
    <div className={admin ? SIDE_WIDTH : 'max-w-6xl'}>
      <PageHeader
        title="Alerts"
        actions={
          <>
            {admin && <SendTestAlertButton />}
            {admin && (
              <Button variant="secondary" asChild>
                <IntegrationsLink id={CHANNELS_CATEGORY}>
                  <PlugZap /> Integrations
                </IntegrationsLink>
              </Button>
            )}
            {tab === 'feed' && (
              <Button
                variant="secondary"
                disabled={unseen === 0 || markAll.isPending}
                onClick={() => markAll.mutate(query, { onError: (e) => toast.error(errorText(e)) })}
              >
                <CheckCheck /> Mark all seen
              </Button>
            )}
          </>
        }
      />
      {admin ? (
        <SectionLayout
          nav={
            <SectionNav
              label="Alerts"
              active={tab}
              onPick={pickTab}
              groups={[
                {
                  items: [
                    {
                      id: 'feed',
                      label: 'Alerts',
                      count: unseenTotal || undefined,
                      countLabel: 'unseen',
                    },
                    { id: 'topics', label: 'What to alert on' },
                    { id: 'texts', label: 'Message text' },
                  ],
                },
              ]}
            />
          }
        >
          {tab === 'feed' && feed()}
          {tab === 'topics' && (
            <div className="max-w-4xl">
              <div className="mb-6 space-y-2">
                <ReminderSwitch />
                <TestAlertSwitch />
              </div>
              <ChannelLine />
              <AlertTopics />
            </div>
          )}
          {tab === 'texts' && <MessageTexts />}
        </SectionLayout>
      ) : (
        feed()
      )}
    </div>
  )

  function feed() {
    return (
      <>
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <Select
            aria-label="Kind"
            value={filters.kind}
            onValueChange={(v) => update({ kind: v })}
            className="w-56"
          >
            <option value="">All kinds</option>
            {(kinds.data ?? []).map((k) => (
              <option key={k} value={k}>
                {kindLabel(k)}
              </option>
            ))}
          </Select>
          <Select
            aria-label="App"
            value={filters.app}
            onValueChange={(v) => update({ app: v })}
            className="w-44"
          >
            <option value="">All apps</option>
            {apps.data?.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </Select>
          <label className="inline-flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={filters.unseen === '1'}
              onChange={(e) => update({ unseen: e.target.checked ? '1' : '' })}
              className="size-4 cursor-pointer accent-brand"
            />
            Unseen only
          </label>
          {filtered && <ClearFilters onClick={clear} />}
        </div>
        <LiveRegion
          text={alerts.data ? `${countText(rows.length, 'alert', !!alerts.hasNextPage)} shown` : ''}
        />
        {alerts.isLoading && <ListSkeleton rows={5} />}
        <QueryError query={alerts} what="the alerts" />
        {alerts.data && rows.length === 0 && filtered && (
          <EmptyState
            icon={SearchX}
            title="No alerts match"
            text="Try another kind or app, or show seen alerts too."
            action={
              <Button variant="secondary" onClick={clear}>
                Clear filters
              </Button>
            }
          />
        )}
        {alerts.data && rows.length === 0 && !filtered && (
          <EmptyState
            icon={Bell}
            title="No alerts yet"
            text={
              admin
                ? 'You get one when an app goes down, a certificate or domain is about to expire, a new script or leak shows up, or an issue comes back. To get them by email or webhook, set up delivery, then send a test alert.'
                : 'You get one when an app goes down, a certificate or domain is about to expire, a new script or leak shows up, or an issue comes back. To get them by email or webhook, set up delivery.'
            }
            action={
              <Button variant="secondary" asChild>
                <IntegrationsLink id={CHANNELS_CATEGORY}>Set up delivery</IntegrationsLink>
              </Button>
            }
          />
        )}
        {rows.length > 0 && (
          <Card>
            <BulkBar selection={selection} shown={rows.length} noun="alert">
              <Button
                variant="ghost"
                size="sm"
                disabled={pickedUnseen === 0 || markMany.isPending}
                onClick={() =>
                  markMany.mutate(selection.ids, {
                    onSuccess: (r) => {
                      toast.success(`${r.changed} alert${r.changed === 1 ? '' : 's'} marked seen`)
                      selection.clear()
                    },
                    onError: (e) => toast.error(errorText(e)),
                  })
                }
              >
                <CheckCheck /> Mark seen
              </Button>
            </BulkBar>
            {rows.map((a) => (
              <AlertRow
                key={a.id}
                alert={a}
                checked={selection.has(a.id)}
                onSelect={() => selection.toggle(a.id)}
              />
            ))}
            <LoadMoreFooter
              rows={LIST_ROWS.alerts}
              shown={rows.length}
              more={!!alerts.hasNextPage}
              busy={alerts.isFetchingNextPage}
              onMore={() => void alerts.fetchNextPage()}
            />
          </Card>
        )}
      </>
    )
  }
}
