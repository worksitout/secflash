// Option forms for the load test and Speed (Lighthouse), shown in the New scan modal's detail pane
// when the check is selected, plus their types, defaults (the load test's come from the app's
// settings) and a small Range slider (ZAP's form is in NewScanZap). Simple checks have no form.
// Values are sent as the per-scan `options` blob. Speed's page list is NewScanSpeedPages.
// Uses: lib/utils. Used by: NewScanDialog (optionsFor), NewScanZap (Range).
import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** Checks whose detail pane shows a configuration form (the rest run as-is). */
export const WITH_OPTIONS = new Set(['zap', 'load_test', 'speed'])

/** Load test options collected in the modal. Capped again on the server (200 visitors, 120s). */
export interface LoadOpts {
  users: number
  seconds: number
  spawn_rate: number
}
export const DEFAULT_LOAD: LoadOpts = { users: 50, seconds: 30, spawn_rate: 5 }

/** Where the load test pane starts: the app's defaults from App settings, else DEFAULT_LOAD. */
export function loadDefaults(
  app: { load_max_users?: number; load_seconds?: number } | undefined,
): LoadOpts {
  const users = app?.load_max_users || DEFAULT_LOAD.users
  return {
    users,
    seconds: app?.load_seconds || DEFAULT_LOAD.seconds,
    spawn_rate: Math.min(DEFAULT_LOAD.spawn_rate, users),
  }
}

/** Lighthouse (PageSpeed) options: which device to emulate and which category scores to fetch. */
export interface SpeedOpts {
  strategy: string
  categories: string[]
}
// Both devices and PageSpeed's three sections by default, matching the report. SEO is not part
// of SecFlash (the worker drops it too).
export const DEFAULT_SPEED: SpeedOpts = {
  strategy: 'both',
  categories: ['performance', 'accessibility', 'best-practices'],
}
const SPEED_CATEGORIES: [string, string][] = [
  ['performance', 'Performance'],
  ['accessibility', 'Accessibility'],
  ['best-practices', 'Best practices'],
]

export function LoadTestOpts({
  load,
  setLoad,
}: {
  load: LoadOpts
  setLoad: (l: LoadOpts) => void
}) {
  return (
    <div className="grid gap-3 p-4">
      <Range
        label="Peak visitors"
        value={load.users}
        min={1}
        max={2000}
        unit=""
        onChange={(v) => setLoad({ ...load, users: v, spawn_rate: Math.min(load.spawn_rate, v) })}
      />
      <Range
        label="For"
        value={load.seconds}
        min={10}
        max={900}
        unit="s"
        onChange={(v) => setLoad({ ...load, seconds: v })}
      />
      <Range
        label="Added per second"
        value={load.spawn_rate}
        min={1}
        max={load.users}
        unit="/s"
        onChange={(v) => setLoad({ ...load, spawn_rate: v })}
      />
      <p className="text-xs text-muted">
        Ramps up to {load.users} visitors over ~{Math.ceil(load.users / load.spawn_rate)}s, then
        holds for {load.seconds}s. Capped at 2000 visitors and 15 min, because this server makes
        the load. More needs a dedicated load box.
      </p>
    </div>
  )
}

export function SpeedOpts({
  speed,
  setSpeed,
  pages,
}: {
  speed: SpeedOpts
  setSpeed: (s: SpeedOpts) => void
  /** The page picker (NewScanSpeedPages), shown as the "Pages" row. */
  pages?: ReactNode
}) {
  function toggleCategory(key: string) {
    const next = speed.categories.includes(key)
      ? speed.categories.filter((c) => c !== key)
      : [...speed.categories, key]
    // Lighthouse always needs at least one category; fall back to performance.
    setSpeed({ ...speed, categories: next.length ? next : ['performance'] })
  }
  return (
    <div className="grid gap-3 p-4">
      <div className="flex items-center gap-3">
        <span className="w-36 text-sm text-muted">Device</span>
        <div className="inline-flex overflow-hidden rounded-md border border-line">
          {['both', 'mobile', 'desktop'].map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => setSpeed({ ...speed, strategy: s })}
              className={cn(
                'px-3 py-1.5 text-sm capitalize',
                speed.strategy === s ? 'bg-raised font-semibold' : '',
              )}
            >
              {s}
            </button>
          ))}
        </div>
      </div>
      <div className="flex items-start gap-3">
        <span className="w-36 shrink-0 text-sm text-muted">Reports</span>
        <div className="flex flex-wrap gap-x-4 gap-y-2">
          {SPEED_CATEGORIES.map(([key, label]) => (
            <label key={key} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="size-4 accent-brand"
                checked={speed.categories.includes(key)}
                onChange={() => toggleCategory(key)}
              />
              {label}
            </label>
          ))}
        </div>
      </div>
      {pages && (
        <div className="flex items-start gap-3">
          <span className="w-36 shrink-0 text-sm text-muted">Pages</span>
          {pages}
        </div>
      )}
    </div>
  )
}

export function Range({
  label,
  value,
  min,
  max,
  unit,
  onChange,
}: {
  label: string
  value: number
  min: number
  max: number
  unit: string
  onChange: (v: number) => void
}) {
  return (
    <div className="flex items-center gap-3">
      <span className="w-36 text-sm text-muted">{label}</span>
      <input
        type="range"
        min={min}
        max={max}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        className="w-48 accent-brand"
      />
      <span className="font-mono text-xs">
        {value}
        {unit}
      </span>
    </div>
  )
}
