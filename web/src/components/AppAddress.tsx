// AppAddress: where an app lives, in one line: its website address, or for a repo-only app (a
// GitHub repo and no website, url null) the repo as owner/name with a GitBranch icon, or for an
// app made from an uploaded file what was uploaded (a zip of the repo, an Android or iOS build).
// appLabel() is the same in plain text (host, else repo, else name), isRepoOnly() the test, and
// isUploadOnly() says the app's scans start from a file (no address and no repo).
// Uses: lucide-react, api/types, lib/utils. Used by: AppAccordion, AppPanel, AppCard,
// OverviewPage, the app pages' subtitles, commandItems, report heads.
import { FileArchive, GitBranch, Smartphone } from 'lucide-react'
import type { App } from '@/api/types'
import { cn } from '@/lib/utils'

type Where = Pick<App, 'url' | 'host' | 'repo'> & { name?: string; upload_kind?: string | null }

const UPLOADED: Record<string, string> = {
  repo_zip: 'Uploaded zip',
  apk: 'Android build',
  ipa: 'iOS build',
}

/** A repo-only app: a GitHub repo and no website address (only the code scan runs on it). */
/** Nothing scans this app right now: it is pending, paused or archived. */
export function isClosed(app: Pick<App, 'status'>): boolean {
  return app.status !== 'active'
}

export function isRepoOnly(app: Pick<App, 'url'>): boolean {
  return !app.url
}

/** No address and no GitHub repo: the app is scanned when a file is uploaded for it. */
export function isUploadOnly(app: Pick<App, 'url' | 'repo'>): boolean {
  return !app.url && !app.repo
}

/** The app's host, else its repo, else its name: for subtitles, hints and search. */
export function appLabel(app: Where): string {
  return app.host || app.repo || app.name || ''
}

export function AppAddress({ app, className }: { app: Where; className?: string }) {
  if (app.url) {
    return <span className={cn('truncate font-mono text-xs text-muted', className)}>{app.url}</span>
  }
  const uploaded = app.repo ? undefined : UPLOADED[app.upload_kind ?? '']
  if (uploaded) {
    const Icon = app.upload_kind === 'repo_zip' ? FileArchive : Smartphone
    return (
      <span
        className={cn('inline-flex min-w-0 items-center gap-1.5 text-xs text-muted', className)}
        title="From an uploaded file: no website"
      >
        <Icon className="size-3.5 shrink-0" aria-hidden />
        <span className="truncate">{uploaded}</span>
      </span>
    )
  }
  return (
    <span
      className={cn(
        'inline-flex min-w-0 items-center gap-1.5 font-mono text-xs text-muted',
        className,
      )}
      title="Repo only: no website"
    >
      <GitBranch className="size-3.5 shrink-0" aria-hidden />
      <span className="truncate">{app.repo ?? 'No repo'}</span>
    </span>
  )
}
