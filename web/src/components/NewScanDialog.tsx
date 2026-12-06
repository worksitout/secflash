// NewScanButton + NewScanDialog: "New report", the only way to start a report (a scan in the API).
// Two steps: (1) what to inspect — the surfaces (SurfaceStep), where Website stands for both the Site
// and Pages check groups; (2) a master–detail check picker — a
// grouped list on the left (CheckListRow) and the selected check's config on the right
// (CheckDetail), with rich option forms for the heavy tools. The footer shows a live summary; Run
// report sends the picked checks (+ their options) and opens the report, which fills in live; the
// one ZAP row queues zap_baseline or zap_full, never both.
// Given `initialKinds` (the report's "Run them"), it opens on step 2 with those checks ticked.
// An app without a repo can link one on step 1 (RepoLinkInline); Code unlocks and is ticked.
// A repo-only app (no website address) gets the Code surface only. An app with no address and no
// repo is scanned from an uploaded file, so its button is "Upload a file" (UploadButton).
// Accounts (the logged-in visit) can be picked once both of the app's test accounts are set
// (useTestAccounts; admins only, so a member sees it locked), and is then ticked by default.
// The body fills the pop-up's fixed height and scrolls inside; the pop-up itself never scrolls
// (overflow-clip), so the footer stays on its bottom edge.
// Where the plan leaves attack-style checks out (hooks-limits), they are listed but can't be picked.
// Speed's pages come from useSpeedPages once Speed is picked (NewScanSpeedPages).
// Uses: hooks, hooks-test-accounts, AdminOnly (useIsAdmin), lib/scanChecks, NewScanSteps,
// NewScanOptions, NewScanSpeedPages, NewScanZap, LoadTestFirewallNote, UploadForm (UploadButton),
// AppAddress (isUploadOnly).
// Used by: Home, Apps, Reports and the app pages, CommandBar.
import { ArrowLeft, ArrowRight, Globe, Radar, Rocket, Swords } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useApps, useSpeedPages, useStartScan } from '@/api/hooks'
import { useAttackChecksOff } from '@/api/hooks-limits'
import { useTestAccounts } from '@/api/hooks-test-accounts'
import { useIsAdmin } from '@/components/AdminOnly'
import { isUploadOnly } from '@/components/AppAddress'
import { Button } from '@/components/ui/button'
import { Dialog, DialogCloseButton, DialogContent, DialogTitle } from '@/components/ui/dialog'
import {
  DEFAULT_SPEED,
  type LoadOpts,
  LoadTestOpts,
  loadDefaults,
  type SpeedOpts,
  SpeedOpts as SpeedOptsForm,
  WITH_OPTIONS,
} from '@/components/NewScanOptions'
import {
  BundleDetail,
  BundleListRow,
  CheckDetail,
  CheckListRow,
  SurfaceStep,
} from '@/components/NewScanSteps'
import { defaultTicked, SpeedPagePicker } from '@/components/NewScanSpeedPages'
import { DEFAULT_ZAP, type ZapOpts, ZapForm, zapPayload } from '@/components/NewScanZap'
import { LoadTestFirewallNote } from '@/components/LoadTestFirewallNote'
import { UploadButton } from '@/components/UploadForm'
import {
  BUNDLED_KINDS,
  BUNDLES,
  type Bundle,
  CHECK,
  CHECKS,
  GROUP_DEFAULT,
  GROUPS,
  type GroupId,
  type ScanCheck,
  defaultSurfaces,
  estimate,
  seedChecks,
  zapKind,
} from '@/lib/scanChecks'
import { cn, errorText } from '@/lib/utils'

export function NewScanButton({
  appId,
  disabled,
  label = 'New report',
}: {
  appId?: number
  disabled?: boolean
  label?: string
}) {
  const [open, setOpen] = useState(false)
  // Radix plays the closing animation before it unmounts the panel, so we keep <NewScanDialog>
  // rendered and let Radix own its presence. `seq` bumps on each open to remount it fresh
  // (back to step 1) instead of showing the last run's picks.
  const [seq, setSeq] = useState(0)
  const apps = useApps()
  const app = appId === undefined ? undefined : apps.data?.find((a) => a.id === appId)
  // Nothing to pull from: a report of this app starts with a newer file.
  if (app && isUploadOnly(app)) return <UploadButton app={app} disabled={disabled} />
  return (
    <>
      <Button
        disabled={disabled}
        onClick={() => {
          setSeq((s) => s + 1)
          setOpen(true)
        }}
      >
        <Radar /> {label}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <NewScanDialog key={seq} appId={appId} onDone={() => setOpen(false)} />
      </Dialog>
    </>
  )
}

export function NewScanDialog({
  appId,
  initialKinds,
  onDone,
}: {
  appId?: number
  /** API check kinds to start with ticked (step 2 opens right away); attack-style ones never. */
  initialKinds?: readonly string[]
  onDone: () => void
}) {
  const apps = useApps()
  const start = useStartScan()
  const navigate = useNavigate()
  const active = (apps.data ?? []).filter((a) => a.status === 'active')
  // Read once: the dialog remounts on every open (NewScanButton's `seq`).
  const [seed] = useState(() =>
    appId !== undefined && initialKinds ? seedChecks(initialKinds) : null,
  )

  const [step, setStep] = useState(seed ? 1 : 0)
  const [picked, setPicked] = useState<number | null>(appId ?? null)
  const app = active.find((a) => a.id === (picked ?? active[0]?.id))

  // The logged-in visit signs in with the app's two test accounts: it can run once both are set.
  // Only an admin may read them; for a member it stays locked.
  const admin = useIsAdmin()
  const testAccounts = useTestAccounts(app?.id ?? 0, admin && Boolean(app?.url))
  const accountsReady = Boolean(app?.url && testAccounts.data?.ready)

  // Until the user ticks a surface, follow the app's default (Code only when it has a repo).
  const [surfaceOverride, setSurfaceOverride] = useState<Set<GroupId> | null>(seed?.groups ?? null)
  const surfaces =
    surfaceOverride ?? new Set<GroupId>(defaultSurfaces(!!app?.repo, !!app?.url, accountsReady))
  // A repo-only app has no website: only the Code group's checks can run on it. Accounts also
  // needs both test accounts.
  const siteOk = (group: GroupId) =>
    group === 'code' || (Boolean(app?.url) && (group !== 'accounts' || accountsReady))

  const [kinds, setKinds] = useState<Set<string>>(seed?.kinds ?? new Set())
  const [selected, setSelected] = useState<string | null>(null)
  const [zap, setZap] = useState<ZapOpts>(DEFAULT_ZAP)
  // The ZAP row runs passive only unless "Also run active attacks" is ticked in its detail pane.
  const [zapActive, setZapActive] = useState(false)
  // The load test starts from the app's own defaults (App settings); edits stay with that app.
  const [loadEdit, setLoadEdit] = useState<{ appId?: number; opts: LoadOpts } | null>(null)
  const load = loadEdit && loadEdit.appId === app?.id ? loadEdit.opts : loadDefaults(app)
  const setLoad = (opts: LoadOpts) => setLoadEdit({ appId: app?.id, opts })
  const [speed, setSpeed] = useState<SpeedOpts>(DEFAULT_SPEED)
  // The plan may leave attack-style checks out. The ZAP row stays: its passive scan only looks.
  const attacksOff = useAttackChecksOff()
  const planOff = (c: ScanCheck) => attacksOff && Boolean(c.attack)

  function applicable(kind: string): boolean {
    const c = CHECK[kind]
    if (c.needsRepo && !app?.repo) return false
    if (planOff(c)) return false
    return surfaces.has(c.group) && siteOk(c.group)
  }

  // Speed's pages: looked up once the Speed check is picked on step 2. Until the person changes
  // them, all but the legal pages are ticked; edits stay with that app. If the list never
  // arrives, no list is sent and the worker tests the saved pages.
  const speedOn = kinds.has('speed') && applicable('speed')
  const speedPages = useSpeedPages(app?.id, step === 1 && speedOn)
  const [pagesEdit, setPagesEdit] = useState<{ appId?: number; ticked: string[] } | null>(null)
  const offered = speedPages.data?.pages ?? []
  const ticked = (
    pagesEdit && pagesEdit.appId === app?.id ? pagesEdit.ticked : defaultTicked(speedPages.data)
  ).filter((u) => offered.some((p) => p.url === u))
  const noSpeedPage = speedOn && offered.length > 0 && ticked.length === 0

  function toggleSurface(groups: GroupId[]) {
    const n = new Set(surfaces)
    const turnOff = groups.some((id) => n.has(id))
    for (const id of groups) {
      if (turnOff) n.delete(id)
      else n.add(id)
    }
    setSurfaceOverride(n)
  }

  // The groups shown on step 2: picked, possible for this app, and with checks built.
  const shownGroups = GROUPS.filter(
    (g) => surfaces.has(g.id) && siteOk(g.id) && CHECKS.some((c) => c.group === g.id),
  )
  const visible = CHECKS.filter((c) => shownGroups.some((g) => g.id === c.group))

  // Moving to step 2 seeds the usual checks and selects the first one for the detail pane.
  function toChecks() {
    const def = new Set<string>()
    for (const g of surfaces) {
      if (!siteOk(g)) continue
      for (const k of GROUP_DEFAULT[g]) if (!CHECK[k].needsRepo || app?.repo) def.add(k)
    }
    setKinds(def)
    const firstBundle = BUNDLES.find((b) => shownGroups.some((g) => g.id === b.group))
    const firstCheck = CHECKS.find(
      (c) => shownGroups.some((g) => g.id === c.group) && !BUNDLED_KINDS.has(c.kind),
    )
    setSelected(firstBundle?.id ?? firstCheck?.kind ?? null)
    setStep(1)
  }

  function toggle(kind: string) {
    if (kind === 'zap' && !kinds.has('zap')) setZapActive(false) // ticking ZAP starts passive only
    setKinds((cur) => {
      const n = new Set(cur)
      if (n.has(kind)) n.delete(kind)
      else n.add(kind)
      return n
    })
  }

  const bundleOn = (b: Bundle) => b.kinds.every((k) => kinds.has(k) && applicable(k))

  function toggleBundle(b: Bundle) {
    const turnOff = bundleOn(b)
    setKinds((cur) => {
      const n = new Set(cur)
      for (const k of b.kinds) {
        if (turnOff) n.delete(k)
        else if (applicable(k)) n.add(k)
      }
      return n
    })
  }

  /** The API kind a row queues: the ZAP row becomes zap_full or zap_baseline. */
  const runKind = (kind: string) => (kind === 'zap' ? zapKind(zapActive) : kind)
  const isAttack = (c: ScanCheck) => (c.kind === 'zap' ? zapActive : Boolean(c.attack))

  function setZapRun(on: boolean, active: boolean) {
    setZapActive(on && active && !attacksOff)
    setKinds((cur) => {
      const n = new Set(cur)
      if (on) n.add('zap')
      else n.delete('zap')
      return n
    })
  }

  const chosen = CHECKS.filter((c) => kinds.has(c.kind) && applicable(c.kind))
  const anyAttack = chosen.some(isAttack)
  const canNext = [...surfaces].some(siteOk)
  const shownIds = new Set(shownGroups.map((g) => g.id))
  const visibleBundles = BUNDLES.filter((b) => shownIds.has(b.group))

  // The right pane follows `selected`, which is a bundle id or a check kind; fall back to the first.
  const resolved = ((): { bundle?: Bundle; check?: ScanCheck } => {
    const b = visibleBundles.find((x) => x.id === selected)
    if (b) return { bundle: b }
    if (selected && CHECK[selected] && shownIds.has(CHECK[selected].group)) {
      return { check: CHECK[selected] }
    }
    if (visibleBundles[0]) return { bundle: visibleBundles[0] }
    const c = visible.find((x) => !BUNDLED_KINDS.has(x.kind))
    return c ? { check: c } : {}
  })()
  const selBundle = resolved.bundle
  const selCheck = resolved.check

  function optionsFor(kind: string) {
    if (kind === 'zap') {
      return (
        <ZapForm
          zap={zap}
          setZap={setZap}
          on={kinds.has('zap')}
          active={zapActive}
          attacksOff={attacksOff}
          setRun={setZapRun}
          app={app}
          onLeave={onDone}
        />
      )
    }
    if (kind === 'load_test') {
      return (
        <>
          {app && kinds.has('load_test') && <LoadTestFirewallNote appId={app.id} />}
          <LoadTestOpts load={load} setLoad={setLoad} />
        </>
      )
    }
    if (kind === 'speed') {
      return (
        <SpeedOptsForm
          speed={speed}
          setSpeed={setSpeed}
          pages={
            app &&
            speedOn && (
              <SpeedPagePicker
                appUrl={app.url ?? ''}
                data={speedPages.data}
                loading={speedPages.isLoading}
                failed={speedPages.isError}
                ticked={ticked}
                setTicked={(t) => setPagesEdit({ appId: app.id, ticked: t })}
                devices={speed.strategy === 'both' ? 2 : 1}
              />
            )
          }
        />
      )
    }
    return null
  }

  function run() {
    if (!app) return
    const ordered = CHECKS.map((c) => c.kind)
      .filter((k) => kinds.has(k) && applicable(k))
      .map(runKind)
    const options: Record<string, Record<string, unknown>> = {}
    if (kinds.has('zap') && applicable('zap')) {
      options[zapKind(zapActive)] = zapPayload(zap, zapActive)
    }
    if (kinds.has('load_test') && applicable('load_test')) {
      options.load_test = { users: load.users, seconds: load.seconds, spawn_rate: load.spawn_rate }
    }
    if (speedOn) {
      options.speed = {
        strategy: speed.strategy,
        categories: speed.categories,
        ...(offered.length > 0 ? { pages: ticked } : {}),
      }
    }
    start.mutate(
      { appId: app.id, kinds: ordered, options: Object.keys(options).length ? options : undefined },
      {
        onSuccess: (scan) => {
          toast.success(`Report of ${app.name} started`)
          onDone()
          navigate(`/reports/${scan.id}`)
        },
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  return (
    <DialogContent
      hideClose
      aria-describedby={undefined}
      className="flex h-[min(840px,90vh)] max-w-[1200px] flex-col overflow-clip p-0"
    >
      {/* The X is in this row, after the app pill, so a long app name truncates instead of
          covering it. */}
      <header className="flex shrink-0 items-center gap-3 border-b border-line py-4 pr-4 pl-6">
        <DialogTitle className="shrink-0 pr-0">New report</DialogTitle>
        <div className="flex shrink-0 gap-1.5">
          <span className={cn('size-1.5 rounded-full', step >= 0 ? 'bg-brand' : 'bg-line')} />
          <span className={cn('size-1.5 rounded-full', step >= 1 ? 'bg-brand' : 'bg-line')} />
        </div>
        <span className="min-w-0 flex-1" />
        {app && (
          <span
            title={app.name}
            className="inline-flex min-w-0 items-center gap-2 rounded-md border border-line bg-raised px-3 py-1.5 text-sm"
          >
            <Globe className="size-4 shrink-0 text-muted" aria-hidden />
            <span className="truncate font-medium">{app.name}</span>
          </span>
        )}
        <DialogCloseButton />
      </header>

      {step === 0 ? (
        <SurfaceStep
          active={active}
          app={app}
          surfaces={surfaces}
          accountsReady={accountsReady}
          onPick={(id) => {
            setPicked(id)
            setSurfaceOverride(null) // re-default for the newly chosen app
          }}
          onToggle={toggleSurface}
          onLinked={() => setSurfaceOverride((cur) => (cur ? new Set([...cur, 'code']) : cur))}
          onLeave={onDone}
        />
      ) : (
        <div className="grid min-h-0 flex-1 grid-cols-[320px_1fr] grid-rows-[minmax(0,1fr)] overflow-clip">
          {/* Left: the grouped list of checks. */}
          <div className="overflow-y-auto border-r border-line bg-sidebar p-3">
            {shownGroups.map((group) => (
              <div key={group.id} className="mb-3">
                <div className="px-2 pt-1 pb-1.5 text-xs font-medium tracking-wider text-muted uppercase">
                  {group.label}
                </div>
                {visibleBundles
                  .filter((b) => b.group === group.id)
                  .map((b) => (
                    <BundleListRow
                      key={b.id}
                      bundle={b}
                      on={bundleOn(b)}
                      selected={selBundle?.id === b.id}
                      onToggle={() => toggleBundle(b)}
                      onSelect={() => setSelected(b.id)}
                    />
                  ))}
                {CHECKS.filter((c) => c.group === group.id && !BUNDLED_KINDS.has(c.kind)).map(
                  (c) => {
                    const locked = Boolean(c.needsRepo && !app?.repo) || planOff(c)
                    return (
                      <CheckListRow
                        key={c.kind}
                        c={c}
                        on={kinds.has(c.kind) && !locked}
                        locked={locked}
                        attack={isAttack(c)}
                        selected={selCheck?.kind === c.kind}
                        onToggle={() => toggle(c.kind)}
                        onSelect={() => setSelected(c.kind)}
                        hasOptions={WITH_OPTIONS.has(c.kind)}
                      />
                    )
                  },
                )}
              </div>
            ))}
          </div>

          {/* Right: the selected bundle or check — its detail and configuration. */}
          <div className="overflow-y-auto px-7 py-6">
            {selBundle ? (
              <BundleDetail bundle={selBundle} on={bundleOn(selBundle)} />
            ) : selCheck ? (
              <CheckDetail
                c={selCheck}
                on={kinds.has(selCheck.kind) && applicable(selCheck.kind)}
                locked={Boolean(selCheck.needsRepo && !app?.repo)}
                planOff={planOff(selCheck)}
                attack={isAttack(selCheck)}
                runs={runKind(selCheck.kind)}
                options={optionsFor(selCheck.kind)}
                appId={app?.id}
                onLeave={onDone}
              />
            ) : (
              <p className="text-sm text-muted">Pick a check on the left to configure it.</p>
            )}
          </div>
        </div>
      )}

      <footer className="flex shrink-0 items-center gap-4 border-t border-line bg-sidebar px-6 py-2.5">
        {step === 1 && (
          <span className="text-sm text-muted">
            <b className="text-fg">{chosen.length}</b> check{chosen.length === 1 ? '' : 's'} ·{' '}
            {estimate(chosen.map((c) => runKind(c.kind)))} ·{' '}
            {anyAttack ? (
              <span className="inline-flex items-center gap-1 font-semibold text-critical">
                <Swords className="size-3.5" aria-hidden /> includes attacks
              </span>
            ) : (
              'only looks'
            )}
          </span>
        )}
        <div className="ml-auto flex gap-2.5">
          {step === 1 && (
            <Button variant="ghost" onClick={() => setStep(0)}>
              <ArrowLeft /> Back
            </Button>
          )}
          {step === 0 ? (
            <Button disabled={!canNext} onClick={toChecks}>
              Next <ArrowRight />
            </Button>
          ) : (
            <Button
              disabled={start.isPending || chosen.length === 0 || noSpeedPage}
              title={noSpeedPage ? 'Tick at least one page for the speed test' : undefined}
              onClick={run}
            >
              <Rocket /> Run report
            </Button>
          )}
        </div>
      </footer>
    </DialogContent>
  )
}
