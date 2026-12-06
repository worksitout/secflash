// IssueList: the result of a useIssues query as a card of IssueRows, with a skeleton while loading
// and an all-good empty state when there are none (or an error with Retry when the query failed, `query`;
// "No issue matches" when the page's search, `searched`, left none).
// Rows can be ticked for bulk actions (Re-check, Ignore…, Mark as expected, Mark as fixed) from the
// header row; selectable={false} turns that off. compact gives the all-good state as one line
// (StateNote), for a list that is one section of a page.
// Uses: IssueRow, BulkBar, IssueBulkActions, lib/useSelection, EmptyState, QueryError, skeletons,
// ui/card.
// Used by: the app pages (Overview, Security and its sections, Speed, Email and domain, Uptime).
import { CircleCheck } from 'lucide-react'
import { type ReactNode, useMemo } from 'react'
import type { Finding } from '@/api/types'
import { BulkBar } from '@/components/BulkBar'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { IssueBulkActions } from '@/components/IssueBulkActions'
import { IssueRow } from '@/components/IssueRow'
import { type FailedQuery, QueryError, queryFailed } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { useSelection } from '@/lib/useSelection'

export function IssueList({
  items,
  loading,
  emptyText,
  showApp = false,
  selectable = true,
  query,
  searched = '',
  compact = false,
  footer,
}: {
  /** The list's last strip (a Pager or LoadMoreFooter). */
  footer?: ReactNode
  items: Finding[] | undefined
  loading: boolean
  emptyText: string
  showApp?: boolean
  selectable?: boolean
  /** The issues query (or queries) behind `items`: a failed one shows an error with Retry. */
  query?: FailedQuery | FailedQuery[]
  /** The page's search, when it filtered `items`. */
  searched?: string
  /** The all-good state as one line instead of the big empty state. */
  compact?: boolean
}) {
  const ids = useMemo(() => (items ?? []).map((i) => i.id), [items])
  const selection = useSelection(ids)
  if (loading) return <ListSkeleton rows={3} />
  const queries = query === undefined ? [] : Array.isArray(query) ? query : [query]
  if (queries.some(queryFailed)) return <QueryError query={queries} what="the issues" />
  if (!items) return null
  if (items.length === 0 && searched.trim())
    return <p className="text-sm text-muted">No issue matches &ldquo;{searched.trim()}&rdquo;.</p>
  if (items.length === 0 && compact) return <StateNote tone="good">{emptyText}</StateNote>
  if (items.length === 0)
    return <EmptyState tone="good" icon={CircleCheck} title="Nothing to fix" text={emptyText} />
  const picked = items.filter((i) => selection.has(i.id))
  return (
    <Card>
      {selectable && (
        <BulkBar selection={selection} shown={items.length} noun="issue">
          <IssueBulkActions issues={picked} onDone={selection.clear} />
        </BulkBar>
      )}
      {items.map((i) => (
        <IssueRow
          key={i.id}
          issue={i}
          showApp={showApp}
          select={
            selectable
              ? { checked: selection.has(i.id), onChange: () => selection.toggle(i.id) }
              : undefined
          }
        />
      ))}
      {footer}
    </Card>
  )
}
