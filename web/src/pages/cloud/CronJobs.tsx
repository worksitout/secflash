// CronJobs: the scheduled jobs of one vercel.json, listed on the Cloud page's Cron jobs part: each
// job is its path, its schedule in plain words and a quiet label for whether its route checks a
// secret. "No secret check" takes the medium colour; the two other states stay muted, since we
// only say "open" when we read the file and found none. cronCounts sums them up for the part's
// entry and heading.
// Uses: hooks-cloud (types), lib/cronWords, lib/utils. Used by: CloudSections.
import type { SetupPart } from '@/api/hooks-cloud'
import { cronWords } from '@/lib/cronWords'
import { cn } from '@/lib/utils'

type HostingFile = SetupPart['files'][number]
type Cron = HostingFile['crons'][number]

const STATE: Record<Cron['state'], { label: string; tone: string }> = {
  checked: { label: 'Checks a secret', tone: 'text-muted' },
  open: { label: 'No secret check', tone: 'text-medium' },
  unknown: { label: 'Couldn’t tell', tone: 'text-muted' },
}

/** The hosting files that schedule jobs, how many jobs they hold, and how many check no secret. */
export function cronCounts(parts: SetupPart[]) {
  const files = parts.flatMap((p) => p.files).filter((f) => f.crons.length > 0)
  const crons = files.flatMap((f) => f.crons)
  return { files, jobs: crons.length, open: crons.filter((c) => c.state === 'open').length }
}

export function CronJobs({ file, crons }: { file: string; crons: Cron[] }) {
  if (crons.length === 0) return null
  return (
    <ul aria-label={`Scheduled jobs in ${file}`} className="divide-y divide-line">
      {crons.map((c) => (
        <li
          key={c.path}
          className="grid grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)_auto] items-baseline gap-6 py-1.5"
        >
          <span className="truncate font-mono text-table" title={c.file ?? undefined}>
            {c.path}
          </span>
          <span className="truncate text-meta text-muted" title={c.schedule}>
            {c.schedule ? cronWords(c.schedule) : ''}
          </span>
          <span className={cn('text-right text-meta', STATE[c.state].tone)}>
            {STATE[c.state].label}
          </span>
        </li>
      ))}
    </ul>
  )
}
