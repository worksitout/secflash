// Presentational pieces of the New scan modal: step 1's surface picker (SurfaceStep, two to a row),
// and step 2's
// master–detail parts — a check row in the left list (CheckListRow) and the right-hand detail/config
// pane (CheckDetail). The list's checkbox is the only on/off control; the detail pane only explains
// and configures. The modal (NewScanDialog) owns the state and wires them. An app without a repo
// gets the repo link (RepoLinkInline) right under the locked Code surface; a repo-only app (no
// website address) has the Website surface locked and no Accounts surface. Accounts stays locked
// until the app's two test accounts are set, with a link to them in App settings under it.
// The hidden checkboxes sit in a `relative` label, so focusing one scrolls its own list, never the
// pop-up (which would leave the footer floating over an empty strip).
// Uses: lib/scanChecks, api/types (App), RepoLink, ui/select, lucide, lib/utils. Used by: NewScanDialog.
import {
  Check,
  Clock,
  Eye,
  GitBranch,
  Globe,
  Layers,
  SlidersHorizontal,
  Swords,
  TriangleAlert,
  Users,
  type LucideIcon,
} from 'lucide-react'
import { Link } from 'react-router'
import type { App } from '@/api/types'
import { RepoLinkInline, repoSettings } from '@/components/RepoLink'
import { Select } from '@/components/ui/select'
import {
  type Bundle,
  CHECK,
  type GroupId,
  type ScanCheck,
  estimate,
  SURFACES,
} from '@/lib/scanChecks'
import { cn } from '@/lib/utils'

const ICONS: Record<string, LucideIcon> = {
  globe: Globe,
  'git-branch': GitBranch,
  users: Users,
}

export function SurfaceStep({
  active,
  app,
  surfaces,
  accountsReady,
  onPick,
  onToggle,
  onLinked,
  onLeave,
}: {
  active: App[]
  app: App | undefined
  surfaces: Set<GroupId>
  /** Both of the app's test accounts are set: the logged-in visit can run. */
  accountsReady: boolean
  onPick: (id: number) => void
  /** The check groups of the surface that was ticked or unticked. */
  onToggle: (groups: GroupId[]) => void
  /** A repo was just linked from here: the pop-up ticks Code. */
  onLinked?: () => void
  /** A link leaves the pop-up for another page. */
  onLeave?: () => void
}) {
  if (active.length === 0) {
    return (
      <div className="flex-1 px-10 py-12 text-sm text-muted">
        No active apps yet. Add one on the Apps page first.
      </div>
    )
  }
  return (
    <div className="flex-1 overflow-y-auto px-10 py-10">
      {active.length > 1 && (
        <div className="mb-6 max-w-sm">
          <label htmlFor="scan-app" className="mb-1.5 block text-sm font-medium">
            App
          </label>
          <Select
            id="scan-app"
            search={active.length > 8}
            value={app?.id ?? ''}
            onValueChange={(v) => onPick(Number(v))}
          >
            {active.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </Select>
        </div>
      )}
      <h3 className="mb-7 font-heading text-2xl font-extrabold">What should we inspect?</h3>
      <div className="grid w-full grid-cols-2 items-start gap-3">
        {/* The logged-in visit needs a website: a repo-only app isn't offered it. */}
        {SURFACES.filter((g) => g.id !== 'accounts' || !app || app.url).map((g) => {
          const SurfaceIcon = ICONS[g.icon] ?? Globe
          const needsRepo = g.id === 'code' && !app?.repo
          const noSite = g.id === 'website' && Boolean(app) && !app?.url
          const needsAccounts = g.id === 'accounts' && !accountsReady
          const disabled = needsRepo || noSite || needsAccounts
          const on = g.groups.some((id) => surfaces.has(id)) && !disabled
          return (
            <div key={g.id} className="grid min-w-0 gap-2">
              <label
                className={cn(
                  'relative flex items-center gap-4 rounded-lg border p-4',
                  on ? 'border-fg/70 bg-raised' : 'border-line',
                  disabled ? 'cursor-not-allowed opacity-55' : 'cursor-pointer hover:border-muted',
                )}
              >
                <input
                  type="checkbox"
                  className="peer sr-only"
                  checked={on}
                  disabled={disabled}
                  onChange={() => onToggle(g.groups)}
                />
                <span
                  aria-hidden
                  className={cn(
                    'grid size-5 shrink-0 place-items-center rounded-sm border peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-focus',
                    on ? 'border-brand bg-brand text-brand-ink' : 'border-muted/60 bg-card',
                  )}
                >
                  {on && <Check className="size-3.5" strokeWidth={3} />}
                </span>
                <span className="grid size-9 shrink-0 place-items-center rounded-md bg-raised [&_svg]:size-4.5">
                  <SurfaceIcon aria-hidden />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block font-medium">{g.label}</span>
                  <span className="block text-sm text-muted">
                    {g.desc}
                    {needsRepo && ' Needs a repo linked to this app.'}
                    {noSite && ' This app has no website address.'}
                  </span>
                </span>
              </label>
              {needsRepo && app && (
                // Under the Code option, not inside it: the option is a label for its checkbox.
                <RepoLinkInline key={app.id} app={app} onLinked={onLinked} onLeave={onLeave} />
              )}
              {needsAccounts && app && (
                // Under the option, not inside it: a link can't sit in its checkbox's label.
                <p className="px-1 text-sm text-muted">
                  Needs the app’s two test accounts.{' '}
                  <Link
                    to={`/apps/${app.id}/settings#test-accounts`}
                    onClick={onLeave}
                    className="text-fg underline underline-offset-2"
                  >
                    Set them in App settings
                  </Link>
                </p>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}

// One row in the left list: a toggle (enable/disable) plus a button (select for the detail pane).
export function CheckListRow({
  c,
  on,
  locked,
  attack,
  selected,
  onToggle,
  onSelect,
  hasOptions,
}: {
  c: ScanCheck
  on: boolean
  locked: boolean
  /** Sends attacks as configured (the ZAP row only when active attacks are ticked). */
  attack: boolean
  selected: boolean
  onToggle: () => void
  onSelect: () => void
  hasOptions: boolean
}) {
  return (
    <div
      className={cn(
        'flex items-center rounded-md',
        selected ? 'bg-raised' : 'hover:bg-hover',
        locked && 'opacity-50',
      )}
    >
      <label
        className={cn(
          'relative grid place-items-center p-2',
          locked ? 'cursor-not-allowed' : 'cursor-pointer',
        )}
      >
        <input
          type="checkbox"
          aria-label={c.title}
          className="peer sr-only"
          checked={on}
          disabled={locked}
          onChange={onToggle}
        />
        <span
          aria-hidden
          className={cn(
            'grid size-5 place-items-center rounded-sm border transition-colors peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-focus',
            on ? 'border-brand bg-brand text-brand-ink' : 'border-muted/60 bg-card',
          )}
        >
          {on && <Check className="size-3.5" strokeWidth={3} />}
        </span>
      </label>
      <button
        type="button"
        onClick={onSelect}
        className="flex min-w-0 flex-1 items-center gap-2 py-2 pr-2 text-left text-sm"
      >
        <span className="min-w-0 flex-1 truncate">{c.title}</span>
        {c.isNew && <span className="size-1.5 shrink-0 rounded-full bg-brand" aria-label="new" />}
        {attack && (
          <Swords className="size-3.5 shrink-0 text-critical" aria-label="sends attacks" />
        )}
        {hasOptions && (
          <SlidersHorizontal className="size-3.5 shrink-0 text-muted" aria-label="has options" />
        )}
      </button>
    </div>
  )
}

// The right pane: the selected check's name, its facts, and its config form (or a note that it runs
// as-is). Turning it on or off is the list's checkbox, so there is no second control here.
export function CheckDetail({
  c,
  on,
  locked,
  planOff = false,
  attack,
  runs,
  options,
  appId,
  onLeave,
}: {
  c: ScanCheck
  on: boolean
  locked: boolean
  /** The plan leaves this check out: it can't be picked, and the pane says so. */
  planOff?: boolean
  /** The app being scanned, for the App settings link when the check is locked. */
  appId?: number
  /** A link leaves the pop-up for another page. */
  onLeave?: () => void
  /** Sends attacks as configured: shows the owner-responsibility warning. */
  attack: boolean
  /** The API kind this row queues, for the time estimate (the ZAP row's depends on its mode). */
  runs: string
  options: React.ReactNode
}) {
  return (
    <div className="max-w-2xl">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <h3 className="flex items-center gap-2 font-heading text-xl font-extrabold">
            {c.title}
            {c.isNew && (
              <span className="rounded bg-brand px-1.5 text-[0.6875rem] font-bold text-brand-ink">
                NEW
              </span>
            )}
          </h3>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted">
            <span className="inline-flex items-center gap-1">
              <Clock className="size-3.5" aria-hidden /> {estimate([runs])}
            </span>
            {attack ? (
              <span className="inline-flex items-center gap-1 text-critical">
                <Swords className="size-3.5" aria-hidden /> sends attacks
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-ok">
                <Eye className="size-3.5" aria-hidden /> only looks
              </span>
            )}
            {c.needs && <span className="text-medium">needs {c.needs}</span>}
            <InScan on={on} />
          </div>
        </div>
      </div>

      <p className="mt-4 text-sm leading-relaxed text-muted">{c.tip}</p>

      {locked && (
        <p className="mt-3 text-sm text-muted">
          Needs a repo linked to this app: go Back to link one, or{' '}
          {appId !== undefined ? (
            <Link
              to={repoSettings(appId)}
              onClick={onLeave}
              className="underline underline-offset-2"
            >
              link it in App settings
            </Link>
          ) : (
            'link it in App settings'
          )}
          .
        </p>
      )}

      {planOff && <p className="mt-3 text-sm text-muted">Not part of this plan.</p>}

      {attack && !planOff && (
        <div className="mt-5 flex items-start gap-3 rounded-lg border border-line bg-raised p-4">
          <TriangleAlert className="size-5 shrink-0 text-critical" aria-hidden />
          <p className="flex-1 text-sm text-muted">
            This sends real attacks or heavy traffic. Only run it against systems you own or are
            clearly authorized to test. You are responsible for how they are used.
          </p>
        </div>
      )}

      <div className="mt-6">
        {options ? (
          <>
            <div className="mb-2 text-xs font-medium tracking-wider text-muted uppercase">
              Options
            </div>
            <div className="rounded-lg border border-line">{options}</div>
          </>
        ) : (
          <p className="text-sm text-muted">Nothing to configure.</p>
        )}
      </div>
    </div>
  )
}

// A bundle row in the left list: one toggle runs all the bundle's checks; the button selects it to
// show the bundle detail on the right.
export function BundleListRow({
  bundle,
  on,
  selected,
  onToggle,
  onSelect,
}: {
  bundle: Bundle
  on: boolean
  selected: boolean
  onToggle: () => void
  onSelect: () => void
}) {
  return (
    <div className={cn('flex items-center rounded-md', selected ? 'bg-raised' : 'hover:bg-hover')}>
      <label className="relative grid cursor-pointer place-items-center p-2">
        <input
          type="checkbox"
          aria-label={bundle.label}
          className="peer sr-only"
          checked={on}
          onChange={onToggle}
        />
        <span
          aria-hidden
          className={cn(
            'grid size-5 place-items-center rounded-sm border transition-colors peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-focus',
            on ? 'border-brand bg-brand text-brand-ink' : 'border-muted/60 bg-card',
          )}
        >
          {on && <Check className="size-3.5" strokeWidth={3} />}
        </span>
      </label>
      <button
        type="button"
        onClick={onSelect}
        className="flex min-w-0 flex-1 items-center gap-2 py-2 pr-2 text-left text-sm font-medium"
      >
        <Layers className="size-3.5 shrink-0 text-muted" aria-hidden />
        <span className="min-w-0 flex-1 truncate">{bundle.label}</span>
        <span className="shrink-0 rounded-full bg-raised px-1.5 text-xs text-muted">
          {bundle.kinds.length}
        </span>
      </button>
    </div>
  )
}

// The right pane for a bundle: its blurb and the list of the checks it runs (title +
// one-line tip each). Its checkbox in the left list turns the whole bundle on or off.
export function BundleDetail({ bundle, on }: { bundle: Bundle; on: boolean }) {
  return (
    <div className="max-w-2xl">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <h3 className="flex items-center gap-2 font-heading text-xl font-extrabold">
            <Layers className="size-5 text-muted" aria-hidden />
            {bundle.label}
          </h3>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted">
            <span className="inline-flex items-center gap-1">
              <Clock className="size-3.5" aria-hidden /> {estimate(bundle.kinds)}
            </span>
            <span className="inline-flex items-center gap-1 text-ok">
              <Eye className="size-3.5" aria-hidden /> only looks
            </span>
            <span>{bundle.kinds.length} checks</span>
            <InScan on={on} />
          </div>
        </div>
      </div>

      {bundle.blurb.map((p, i) => (
        <p key={i} className="mt-4 text-sm leading-relaxed text-muted">
          {p}
        </p>
      ))}

      <div className="mt-6">
        <div className="mb-2 text-xs font-medium tracking-wider text-muted uppercase">Includes</div>
        <ul className="divide-y divide-line rounded-lg border border-line">
          {bundle.kinds.map((k) => {
            const c = CHECK[k]
            return (
              <li key={k} className="px-4 py-2.5">
                <div className="flex items-center gap-2 text-sm font-medium text-fg">
                  {c?.title ?? k}
                  {c?.isNew && (
                    <span className="rounded bg-brand px-1.5 text-[0.6875rem] font-bold text-brand-ink">
                      NEW
                    </span>
                  )}
                </div>
                {c?.tip && <p className="mt-0.5 text-xs text-muted">{c.tip}</p>}
              </li>
            )
          })}
        </ul>
      </div>
    </div>
  )
}

// Whether the selected check is in this scan, as text: the list's checkbox is the control, this only
// mirrors it so the detail pane never reads as "on" when it isn't.
function InScan({ on }: { on: boolean }) {
  return (
    <span className={cn('inline-flex items-center gap-1', on ? 'text-fg' : 'text-muted')}>
      {on ? <Check className="size-3.5" aria-hidden /> : null}
      {on ? 'in this report' : 'not picked: tick it in the list'}
    </span>
  )
}
