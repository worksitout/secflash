// The issue panel a box on a map opens: the same IssueSheet as an issue row, filled from the issue
// loaded by its id, with a link to the issue's own page (where it is marked or re-checked).
// Uses: api/hooks (useIssue), IssueSheet, Ago, QueryError, ui (button, skeleton), react-router.
// Used by: pages/app/SurfaceMap.
import { ArrowUpRight } from 'lucide-react'
import { Link } from 'react-router'
import { useIssue } from '@/api/hooks'
import { Ago } from '@/components/Ago'
import { IssueDetails, IssueSheet } from '@/components/IssueSheet'
import { QueryError } from '@/components/QueryError'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'

export function MapIssueSheet({
  findingId,
  onClose,
  returnFocus,
}: {
  findingId: number
  onClose: () => void
  /** The box that opened the panel: focus goes back there. */
  returnFocus: () => HTMLElement | null
}) {
  const query = useIssue(findingId)
  const issue = query.data
  return (
    <IssueSheet
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      returnFocus={returnFocus}
      code={issue?.code}
      severity={issue?.severity ?? 'info'}
      title={issue?.title ?? 'Issue'}
      where={issue?.location}
      status={issue?.status}
      confidence={issue}
      meta={
        issue && (
          <>
            <Ago iso={issue.first_seen} prefix="First seen " />
            {issue.status !== 'fixed' && <Ago iso={issue.last_seen} prefix="Last checked " />}
          </>
        )
      }
      footer={
        <Button size="sm" variant="ghost" asChild className="ml-auto">
          <Link to={`/issues/${findingId}`}>
            Open issue page <ArrowUpRight />
          </Link>
        </Button>
      }
    >
      <QueryError query={query} what="the issue" bare />
      {query.isLoading && (
        <div aria-busy="true" aria-label="Loading" className="space-y-3">
          <Skeleton className="h-5 w-1/3" />
          <Skeleton className="h-4 w-full" />
          <Skeleton className="h-4 w-full" />
        </div>
      )}
      {issue && (
        <IssueDetails
          code={issue.code}
          summary={issue.summary}
          fix={issue.fix}
          evidence={{
            evidence: issue.evidence,
            check_id: issue.check_id,
            source: issue.source,
            locations: [issue.location],
            count: 1,
          }}
        />
      )}
    </IssueSheet>
  )
}
