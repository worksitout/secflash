// TrackerIssueLink: the small "Linear ENG-12", "Jira SEC-4", "Plane SEC-3" or "Asana task" link on an
// issue the issues sync opened there (App settings → Issue tracker), with the tracker's logo; opens in a new tab.
// Uses: Logo, src/api/types, lib/utils. Used by: IssueRow (its panel), IssuePage, report/FindingBody.
import { Logo } from '@/components/Logo'
import type { Finding } from '@/api/types'
import { cn } from '@/lib/utils'

const NAMES: Record<string, string> = {
  linear: 'Linear',
  jira: 'Jira',
  plane: 'Plane',
  asana: 'Asana',
}

export function TrackerIssueLink({
  issue,
  className,
}: {
  issue: Finding['tracker_issue']
  className?: string
}) {
  if (!issue) return null
  const name = NAMES[issue.tracker] ?? issue.tracker
  return (
    <a
      href={issue.url}
      target="_blank"
      rel="noopener noreferrer"
      title={`The ${name} issue SecFlash opened for this one`}
      className={cn(
        'inline-flex shrink-0 items-center gap-1 font-mono text-xs text-muted hover:text-fg',
        className,
      )}
    >
      <Logo name={name} kind="tracker" bare className="size-3" />
      {name} {issue.key || 'task'}
    </a>
  )
}
