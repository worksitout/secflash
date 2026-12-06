// AppAccordion: the one list of apps, on Home and on Apps: one card of rows. A collapsed row is the
// app's name (a link that opens the app), its uptime (status dot and 30-day %), when its last
// report ran, the ⋯ menu and a chevron, on one line. Clicking anywhere else on the row, or the
// chevron button (aria-expanded), opens it in place, closing any other (AppPanel: scores, open
// issues, last report, uptime strip, SSL). Every row (an app, a preview, a pending app) has the
// same menu on its ⋯ button and on right-click (RowMenu, defined in rowActions).
// Pending apps keep Approve and Reject on their row and don't open (there is nothing to show yet).
// An app's previews follow it, indented, with a "Preview · expires in 5 days" tag.
// Apps this person pinned (the menu's Pin) come first, in their usual order, with a pin mark
// before the name; the rest follow, and Load more counts after that.
// A repo-only app (no website) shows "Repo only" in place of the uptime.
// The list loads 25 apps at a time (the app-wide Rows choice); the standard footer is its last
// strip, and an app's previews come with it without counting. AppRowsSkeleton is the list loading.
// Uses: AppPanel, Ago, AppSummary (from /api/home), PendingActions, NewScanButton, RowMenu,
// rowActions, KeepPreviewButton, StatusBadge, AppAddress, pages/cloud/loadMore (useLoadMore),
// api/hooks-pins,
// ui/skeleton, lib/uptime, lib/previews. Used by: Home page, Apps page.
import { ChevronDown, CornerDownRight, GitBranch, Pin } from 'lucide-react'
import { Fragment } from 'react'
import { Link } from 'react-router'
import { pinnedFirst, usePinnedApps } from '@/api/hooks-pins'
import type { App, AppSummary } from '@/api/types'
import { Ago } from '@/components/Ago'
import { AppAddress, isClosed, isRepoOnly } from '@/components/AppAddress'
import { PendingActions } from '@/components/AppCard'
import { AppPanel, UptimeDot, uptimeWord } from '@/components/AppPanel'
import { KeepPreviewButton } from '@/components/KeepPreviewButton'
import { NewScanButton } from '@/components/NewScanDialog'
import { RowMenu, RowMenuButton } from '@/components/RowMenu'
import { useAppRow } from '@/components/rowActions'
import { StatusBadge } from '@/components/StatusBadge'
import { Card } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { previewTag } from '@/lib/previews'
import { formatUptime } from '@/lib/uptime'
import { cn } from '@/lib/utils'
import { useLoadMore } from '@/components/useLoadMore'

export function AppAccordion({
  apps,
  summaries,
  summariesReady = true,
  openId,
  onToggle,
}: {
  apps: App[]
  /** Per-app summary from /api/home (uptime, SSL); missing while it loads. */
  summaries: Map<number, AppSummary>
  /** False while /api/home is still loading: an app with no summary then says so, not "no data". */
  summariesReady?: boolean
  openId: number | null
  onToggle: (id: number) => void
}) {
  const { top, previews } = groupPreviews(apps)
  const pinned = usePinnedApps()
  const { shown, footer } = useLoadMore(pinnedFirst(top, pinned))
  return (
    <Card>
      {/* The rows sit in their own block so the last one drops its line above the footer's. */}
      <div>
        {shown.map((app) =>
          app.parent_id != null ? (
            <PreviewRow key={app.id} app={app} />
          ) : (
            <Fragment key={app.id}>
              {app.status === 'pending' ? (
                <PendingRow app={app} pinned={pinned.has(app.id)} />
              ) : (
                <AppRow
                  app={app}
                  summary={summaries.get(app.id)}
                  ready={summariesReady}
                  pinned={pinned.has(app.id)}
                  open={openId === app.id}
                  onToggle={() => onToggle(app.id)}
                />
              )}
              {(previews.get(app.id) ?? []).map((p) => (
                <PreviewRow key={p.id} app={p} />
              ))}
            </Fragment>
          ),
        )}
      </div>
      {footer}
    </Card>
  )
}

/** The list while it loads: rows shaped like a collapsed app row. */
export function AppRowsSkeleton({ rows = 3 }: { rows?: number }) {
  return (
    <Card aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div
          key={i}
          className="flex items-center gap-4 border-b border-line py-2 pr-3 pl-5 last:border-b-0"
        >
          <div className="min-w-0 flex-1">
            <Skeleton className="h-5 w-48" />
          </div>
          <Skeleton className="h-4 w-44 shrink-0" />
          <Skeleton className="h-4 w-40 shrink-0" />
          <Skeleton className="size-8 shrink-0" />
          <Skeleton className="size-8 shrink-0" />
        </div>
      ))}
    </Card>
  )
}

/** The mark before a pinned app's name. */
function PinMark() {
  return (
    <span className="mr-2 inline-flex shrink-0 align-middle text-muted" title="Pinned">
      <Pin className="size-3.5" aria-hidden />
      <span className="sr-only">Pinned</span>
    </span>
  )
}

/** The rows in order: apps, each followed by its previews. A preview whose app isn't in the list
 * (the search left it out) stands on its own row, still marked as a preview. */
export function groupPreviews(apps: App[]): { top: App[]; previews: Map<number, App[]> } {
  const ids = new Set(apps.map((a) => a.id))
  const previews = new Map<number, App[]>()
  for (const a of apps) {
    if (a.parent_id != null && ids.has(a.parent_id)) {
      previews.set(a.parent_id, [...(previews.get(a.parent_id) ?? []), a])
    }
  }
  const top = apps.filter((a) => a.parent_id == null || !ids.has(a.parent_id))
  return { top, previews }
}

/** A preview, indented under its app: name, the "Preview · expires in 5 days" tag, its last
 * report, Keep 7 more days and New report (or Approve and Reject while it is pending). */
function PreviewRow({ app }: { app: App }) {
  const row = useAppRow(app)
  return (
    <RowMenu actions={row.actions}>
      <div
        data-testid={`preview-row-${app.id}`}
        className="flex items-center gap-3 border-b border-line py-2 pr-3 pl-10 last:border-b-0"
      >
        <CornerDownRight className="size-4 shrink-0 text-muted" aria-hidden />
        {row.rename ?? (
          <Link
            to={`/apps/${app.id}/overview`}
            className="min-w-0 truncate font-mono text-sm text-fg no-underline hover:underline"
          >
            {app.name}
          </Link>
        )}
        <span className="shrink-0 rounded-sm bg-raised px-1.5 py-0.5 text-xs text-muted">
          {previewTag(app)}
        </span>
        {app.status === 'pending' && <StatusBadge status="pending" />}
        <span className="flex-1" />
        {app.status === 'pending' ? (
          <PendingActions app={app} />
        ) : (
          <>
            <span className="shrink-0 text-xs text-muted">
              {app.last_scan_at ? (
                <Ago iso={app.last_scan_at} prefix="Last report " />
              ) : (
                'No report yet'
              )}
            </span>
            <KeepPreviewButton app={app} variant="ghost" />
            <NewScanButton appId={app.id} disabled={isClosed(app)} />
          </>
        )}
        <RowMenuButton actions={row.actions} label={`More actions for ${app.name}`} />
        {row.dialogs}
      </div>
    </RowMenu>
  )
}

function PendingRow({ app, pinned }: { app: App; pinned: boolean }) {
  const row = useAppRow(app)
  return (
    <RowMenu actions={row.actions}>
      <div className="flex items-center gap-4 border-b border-line px-5 py-3 last:border-b-0">
        <span className="flex min-w-0 items-center">
          {pinned && <PinMark />}
          {row.rename ?? <span className="truncate font-heading font-extrabold">{app.name}</span>}
        </span>
        <StatusBadge status="pending" />
        <AppAddress app={app} className="min-w-0 flex-1" />
        <PendingActions app={app} />
        <RowMenuButton actions={row.actions} label={`More actions for ${app.name}`} />
        {row.dialogs}
      </div>
    </RowMenu>
  )
}

function AppRow({
  app,
  summary,
  ready,
  pinned,
  open,
  onToggle,
}: {
  app: App
  summary: AppSummary | undefined
  ready: boolean
  pinned: boolean
  open: boolean
  onToggle: () => void
}) {
  const panelId = `app-panel-${app.id}`
  const up = summary?.uptime
  const row = useAppRow(app)
  return (
    <div className="border-b border-line last:border-b-0">
      {/* The row toggles on a click anywhere but the name link (which opens the app) and the
          chevron button (which also toggles). Keyboard users get both by Tab: the link, then the
          button; the row itself needs no focus. */}
      <RowMenu actions={row.actions}>
        <div
          data-testid={`app-row-${app.id}`}
          onClick={(e) => {
            if (!(e.target as HTMLElement).closest('a, button, input')) onToggle()
          }}
          className={cn(
            'flex cursor-pointer items-center gap-4 py-2 pr-3 pl-5 hover:bg-raised',
            open && 'bg-raised',
          )}
        >
          <h3 className="min-w-0 flex-1 truncate">
            {pinned && <PinMark />}
            {row.rename ?? (
              <Link
                to={`/apps/${app.id}/overview`}
                className="font-heading font-extrabold text-fg no-underline hover:underline"
              >
                {app.name}
              </Link>
            )}
          </h3>
          {(app.status === 'paused' || app.status === 'archived') && (
            <StatusBadge status={app.status} />
          )}
          {isRepoOnly(app) ? (
            <span className="inline-flex w-44 shrink-0 items-center gap-2 text-sm text-muted">
              <GitBranch className="size-3.5" aria-hidden /> Repo only
            </span>
          ) : (
            <span className="inline-flex w-44 shrink-0 items-center gap-2 text-sm">
              <UptimeDot up={up} />
              <span className="sr-only">{uptimeWord(up)},</span>
              {up?.uptime_30d !== null && up?.uptime_30d !== undefined ? (
                <span>
                  {formatUptime(up.uptime_30d)} <span className="text-xs text-muted">uptime</span>
                </span>
              ) : (
                <span className="text-muted">No uptime yet</span>
              )}
            </span>
          )}
          <span className="w-40 shrink-0 text-right text-xs text-muted">
            {app.last_scan_at ? (
              <Ago iso={app.last_scan_at} prefix="Last report " />
            ) : (
              'No report yet'
            )}
          </span>
          <RowMenuButton actions={row.actions} label={`More actions for ${app.name}`} />
          <button
            type="button"
            aria-expanded={open}
            aria-controls={panelId}
            aria-label={`${open ? 'Hide' : 'Show'} details of ${app.name}`}
            onClick={onToggle}
            className="flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted hover:bg-hover hover:text-fg focus-visible:outline-2 focus-visible:outline-focus"
          >
            <ChevronDown
              aria-hidden
              className={cn('size-4 transition-transform', open && 'rotate-180')}
            />
          </button>
          {row.dialogs}
        </div>
      </RowMenu>
      {open && <AppPanel id={panelId} app={app} summary={summary} ready={ready} />}
    </div>
  )
}
