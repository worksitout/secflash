// SetupParts: the Cloud page's Repo setup parts, what the code scan read in each app's repo with
// no account connected. SetupPartBody is one part (CI workflows, Hosting config or Infrastructure
// files) under its heading: the files read, with which security headers each sets (a fact, not a
// finding) and, for a vercel.json, a link to its scheduled jobs on the Cron jobs part; then its
// open issues as the usual one-line rows that open the issue panel, a page at a time (Load more).
// CronFiles is the Cron jobs part: each vercel.json with its jobs listed (CronJobs).
// Uses: hooks-cloud (types), CronJobs, IssueRow, Logo, loadMore, ui/card. Used by: CloudSections.
import type { SetupPart } from '@/api/hooks-cloud'
import { IssueRow } from '@/components/IssueRow'
import { Logo } from '@/components/Logo'
import { Card } from '@/components/ui/card'
import { useLoadMore } from '@/components/useLoadMore'
import { CronJobs } from './CronJobs'

type HostingFile = SetupPart['files'][number]

// A host the API names by its product, drawn with its company's logo.
const LOGO_NAME: Record<string, string> = { 'Cloudflare Workers': 'Cloudflare' }

/** "3 files", for a part's heading. */
export const filesFact = (n: number) => (n ? `${n} file${n === 1 ? '' : 's'}` : undefined)

function FileHead({ file, showApp }: { file: HostingFile; showApp: boolean }) {
  return (
    <span className="flex min-w-0 items-center gap-3">
      <Logo name={LOGO_NAME[file.host] ?? file.host} kind="hosting" size="sm" />
      <span className="truncate font-mono text-table">{file.file}</span>
      {showApp && <span className="shrink-0 text-meta text-muted">{file.app_name}</span>}
    </span>
  )
}

function FileRow({
  file,
  showApp,
  onCrons,
}: {
  file: HostingFile
  showApp: boolean
  /** Opens the Cron jobs part, where this file's jobs are listed. */
  onCrons?: () => void
}) {
  const headers = file.headers
  const jobs = file.crons.length
  return (
    <li className="px-5 py-2">
      <div className="grid min-h-7 grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] items-center gap-6">
        <FileHead file={file} showApp={showApp} />
        {headers && (
          <span className="truncate text-right text-meta text-muted" title={headers.join(', ')}>
            {headers.length ? `Sets ${headers.join(', ')}` : 'Sets no security headers'}
          </span>
        )}
      </div>
      {jobs > 0 && onCrons && (
        <button
          type="button"
          onClick={onCrons}
          className="ml-9 cursor-pointer text-meta text-muted underline-offset-2 hover:text-fg hover:underline"
        >
          {jobs} scheduled job{jobs === 1 ? '' : 's'}
        </button>
      )}
    </li>
  )
}

/** One part's files and issues; its heading (CloudGroup) names it and says its state. */
export function SetupPartBody({
  part,
  showApp,
  onCrons,
}: {
  part: SetupPart
  showApp: boolean
  onCrons?: () => void
}) {
  const { shown, footer } = useLoadMore(part.issues, true)
  if (!part.files.length && !part.issues.length) return null
  return (
    <Card className="divide-y divide-line overflow-hidden">
      {part.files.length > 0 && (
        <ul aria-label={`${part.name} files`} className="divide-y divide-line">
          {part.files.map((file) => (
            <FileRow
              key={`${file.app_id}:${file.file}`}
              file={file}
              showApp={showApp}
              onCrons={onCrons}
            />
          ))}
        </ul>
      )}
      {part.issues.length > 0 && (
        <div>
          {shown.map((issue) => (
            <IssueRow key={issue.id} issue={issue} showApp={showApp} />
          ))}
          {footer}
        </div>
      )}
    </Card>
  )
}

/** The Cron jobs part: every file that schedules jobs, each with its jobs. */
export function CronFiles({ files, showApp }: { files: HostingFile[]; showApp: boolean }) {
  return (
    <Card className="overflow-hidden">
      <ul aria-label="Files with scheduled jobs" className="divide-y divide-line">
        {files.map((file) => (
          <li key={`${file.app_id}:${file.file}`} className="px-5 py-2">
            <div className="flex min-h-7 items-center">
              <FileHead file={file} showApp={showApp} />
            </div>
            <div className="pl-9">
              <CronJobs file={file.file} crons={file.crons} />
            </div>
          </li>
        ))}
      </ul>
    </Card>
  )
}
