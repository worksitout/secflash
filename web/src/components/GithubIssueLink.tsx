// GithubIssueLink: the small "GitHub #123" link on an issue that the GitHub issues sync opened
// on GitHub (App settings → GitHub issues). A Lucide icon, never the GitHub logo; opens in a new tab.
// Uses: lucide-react, src/api/types, lib/utils. Used by: IssueRow (its panel), IssuePage, report/FindingBody.
import { Logo } from '@/components/Logo'
import type { Finding } from '@/api/types'
import { cn } from '@/lib/utils'

export function GithubIssueLink({
  issue,
  className,
}: {
  issue: Finding['github_issue']
  className?: string
}) {
  if (!issue) return null
  return (
    <a
      href={issue.url}
      target="_blank"
      rel="noopener noreferrer"
      title="The GitHub issue SecFlash opened for this one"
      className={cn(
        'inline-flex shrink-0 items-center gap-1 font-mono text-xs text-muted hover:text-fg',
        className,
      )}
    >
      <Logo name="GitHub" kind="tracker" bare className="size-3" />
      GitHub #{issue.number}
    </a>
  )
}
