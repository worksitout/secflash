// RepoGaps: "Not found in your repos", the Cloud page's list of what the code scans looked for
// and didn't find, apart from what the repos use. One row per kind of gap (not one per repo): its
// own icon, what is missing, why it matters and which repos lack it. A row opens in place to its
// potential solutions. These are suggestions, not issues, so they carry no severity: the list sits
// on the plain card colour inside a firm 1.5px line, and each icon is on an ink tile (dark on the
// light theme, light on the dark one).
// Uses: hooks-cloud (types), lucide-react, lib/utils. Used by: RepoScanSection.
import {
  Activity,
  ArrowUpRight,
  Bug,
  ChevronDown,
  CircleDashed,
  DatabaseBackup,
  Gauge,
  GitPullRequest,
  type LucideIcon,
  PackageCheck,
  ShieldHalf,
} from 'lucide-react'
import { useId, useState } from 'react'
import type { RepoScan } from '@/api/hooks-cloud'
import { cn } from '@/lib/utils'

type Suggestion = RepoScan['could_add'][number]

export interface Gap {
  item: Suggestion
  /** The apps whose repo lacks it, in the page's order. */
  apps: string[]
}

const ICONS: Record<string, LucideIcon> = {
  error_tracking: Bug,
  waf_cdn: ShieldHalf,
  rate_limiting: Gauge,
  backups: DatabaseBackup,
  uptime: Activity,
  dependency_updates: PackageCheck,
  ci_security: GitPullRequest,
}

const HEAD = 'text-meta font-medium tracking-wide text-muted uppercase'

/** The API words each gap as a sentence ("We didn't find backups in this repo."). The heading
 * says that part once, so a row leads with the thing itself: "Backups". */
export function gapName(title: string): string {
  const found = /^We didn['’]t find (?:an? )?(.+?) in this repo\.?$/.exec(title)
  if (!found) return title
  return found[1][0].toUpperCase() + found[1].slice(1)
}

/** One entry per kind of gap across the repos, in the order the API lists them. */
export function mergeGaps(scans: RepoScan[]): Gap[] {
  const byId = new Map<string, Gap>()
  for (const scan of scans)
    for (const item of scan.could_add) {
      const gap = byId.get(item.id)
      if (gap) gap.apps.push(scan.app_name)
      else byId.set(item.id, { item, apps: [scan.app_name] })
    }
  return [...byId.values()]
}

function GapRow({ gap, cols, showApps }: { gap: Gap; cols: string; showApps: boolean }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const { item, apps } = gap
  const Icon = ICONS[item.id] ?? CircleDashed
  const name = gapName(item.title)
  return (
    <li>
      <h4 className="font-sans">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen(!open)}
          className={cn(cols, 'w-full cursor-pointer py-3 text-left hover:bg-hover')}
        >
          <span className="grid size-9 place-items-center rounded bg-fg text-card">
            <Icon className="size-4.5" aria-hidden />
          </span>
          <span className="min-w-0">
            <span className="block text-body font-semibold text-fg">{name}</span>
            <span className="block text-meta font-normal text-muted">{item.why}</span>
          </span>
          {showApps && <span className="text-meta font-normal text-muted">{apps.join(', ')}</span>}
          <span className="truncate text-meta font-normal text-muted">
            {!open && item.options.map((o) => o.name).join(', ')}
          </span>
          <ChevronDown
            className={cn('size-4 text-muted transition-transform', open && 'rotate-180')}
            aria-hidden
          />
        </button>
      </h4>
      <ul
        id={id}
        hidden={!open}
        aria-label={`Potential solutions: ${name}`}
        className="grid grid-cols-2 gap-x-10 border-t border-line bg-well py-2 pr-5 pl-18"
      >
        {item.options.map((o) => (
          <li key={o.name} className="flex min-w-0 items-baseline gap-3 py-1.5">
            <a
              href={o.url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex shrink-0 items-center gap-1 text-body font-medium text-fg underline-offset-2 hover:underline"
            >
              {o.name}
              <ArrowUpRight className="size-3.5 text-muted" aria-hidden />
            </a>
            <span className="truncate text-meta text-muted" title={o.note}>
              {o.note}
            </span>
          </li>
        ))}
      </ul>
    </li>
  )
}

export function RepoGaps({ scans }: { scans: RepoScan[] }) {
  const gaps = mergeGaps(scans)
  if (gaps.length === 0) return null
  // With one repo read, every row would name the same repo: the column goes.
  const showApps = scans.length > 1
  const cols = cn(
    'grid items-center gap-4 px-5',
    showApps
      ? 'grid-cols-[2.25rem_minmax(0,2fr)_10rem_minmax(0,1fr)_1rem]'
      : 'grid-cols-[2.25rem_minmax(0,2fr)_minmax(0,1fr)_1rem]',
  )
  return (
    <div className="overflow-hidden rounded-lg border-[1.5px] border-button-line bg-card">
      <div aria-hidden className={cn(cols, HEAD, 'min-h-9 border-b border-line')}>
        <span />
        <span>We didn’t find</span>
        {showApps && <span>In the repo of</span>}
        <span>Potential solutions</span>
        <span />
      </div>
      <ul aria-label="Not found in your repos" className="divide-y divide-line">
        {gaps.map((gap) => (
          <GapRow key={gap.item.id} gap={gap} cols={cols} showApps={showApps} />
        ))}
      </ul>
    </div>
  )
}
