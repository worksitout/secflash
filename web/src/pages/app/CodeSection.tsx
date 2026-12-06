// The Code section of the Security page (it was its own page; /code lands here): what the scan of
// the app's code found, from its GitHub repo or from a file uploaded for it (a repo zip, a mobile
// build). Without either it links straight to App settings' GitHub repo block; with a repo it
// links to the repo; with an uploaded file it says what was uploaded and links to where a newer
// one goes. It offers the newest SBOM (when a code scan made one), says what the newest code scan
// could not read (ScanNotes) and lists the open code issues.
// Uses: react-router, lucide-react, IssueList, EmptyState (StateNote), RepoLink (repoSettings),
// AppAddress, SecurityParts, lib/results, lib/sbomText. Used by: SecurityPage.
import { Download, ExternalLink, GitBranch } from 'lucide-react'
import { Link } from 'react-router'
import type { App, Finding } from '@/api/types'
import { AppAddress } from '@/components/AppAddress'
import { StateNote } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import type { FailedQuery } from '@/components/QueryError'
import { repoSettings } from '@/components/RepoLink'
import { ScanNotes } from '@/components/ScanNotes'
import type { CodeScanData } from '@/lib/results'
import { sbomText } from '@/lib/sbomText'
import { SecuritySection } from './SecurityParts'

/** Whether anything reads this app's code: a GitHub repo, or a file uploaded for it. */
export function hasCode(app: Pick<App, 'repo' | 'upload_kind'>): boolean {
  return Boolean(app.repo) || Boolean(app.upload_kind)
}

export function CodeSection({
  app,
  items,
  loading,
  query,
  search,
  sbom,
  notes,
}: {
  app: App
  /** Its open issues after the search. */
  items: Finding[] | undefined
  loading: boolean
  query: FailedQuery[]
  search: string
  /** What the newest code scan said about its SBOM. */
  sbom?: CodeScanData['sbom']
  /** What the newest code scan could not read, one sentence each. */
  notes?: string[]
}) {
  return (
    <SecuritySection
      id="code"
      title="Code"
      range="SF-SEC-700–999"
      items={hasCode(app) ? items : undefined}
    >
      {hasCode(app) ? (
        <>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
            {app.repo ? (
              <a
                href={app.repo_url ?? `https://github.com/${app.repo}`}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1.5 font-mono text-xs underline underline-offset-2"
              >
                {app.repo} · {app.repo_branch || 'default branch'}
                <ExternalLink className="size-3" aria-hidden />
              </a>
            ) : (
              <>
                <AppAddress
                  app={{ url: null, host: null, repo: null, upload_kind: app.upload_kind }}
                />
                <Link
                  to={`/apps/${app.id}/settings#uploads`}
                  className="text-xs underline underline-offset-2"
                >
                  Upload a newer file
                </Link>
              </>
            )}
            {sbom?.stored && (
              <a
                href={`/api/apps/${app.id}/sbom`}
                download
                className="inline-flex items-center gap-1.5 text-xs underline underline-offset-2"
              >
                <Download className="size-3" aria-hidden />
                Download SBOM
                <span className="text-muted">(CycloneDX · {sbomText(sbom)})</span>
              </a>
            )}
          </div>
          <ScanNotes notes={notes} />
          <IssueList
            items={items}
            loading={loading}
            query={query}
            searched={search}
            compact
            emptyText={
              app.repo
                ? 'No open code issues. Run a report with the Code check to look at the repo.'
                : 'No open issues from the last uploaded file.'
            }
          />
        </>
      ) : (
        <StateNote tone="neutral" icon={GitBranch}>
          No repo linked.{' '}
          <Link to={repoSettings(app.id)}>Link this app’s repo in App settings</Link> to scan its
          code: packages with known holes, malicious packages and licences, secrets in the git
          history, Docker and config files, and risky patterns.
        </StateNote>
      )}
    </SecuritySection>
  )
}
