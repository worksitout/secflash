// React Query hooks for the Issues page and bulk actions: the issues list in pages of 100 with the
// API's total and counts per severity ("Load more"), and one action on many issues (re-check,
// ignore with one reason, mark as expected, snooze until a day, reopen, mark fixed, assign to a
// person, unassign) sent in chunks of at most 500.
// Uses: @tanstack/react-query, src/api/client.ts, hooks (IssueFilters, useRefreshAll),
// lib/project. Used by: IssuesPage, IssueBulkActions, api/expected.
import { useInfiniteQuery, useMutation } from '@tanstack/react-query'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'
import { useProject } from '@/lib/project'
import { api, call } from './client'
import { type IssueFilters, useRefreshAll } from './hooks'
import type { components } from './schema'

export const ISSUE_PAGE = LIST_ROWS.issues
export type IssueSort = 'worst' | 'newest' | 'oldest' | 'app'
export type BulkAction = components['schemas']['BulkIssueAction']['action']
export type BulkResult = components['schemas']['BulkIssueResult']
/** What snooze (the day, YYYY-MM-DD) and assign (the person) need besides the ids. */
export type BulkExtra = { until?: string; assignee_id?: number }
/** The API takes at most this many ids per bulk call. */
export const BULK_MAX = 500

export const useIssuePages = (f: IssueFilters & { sort?: IssueSort }) => {
  const { projectId } = useProject()
  const size = usePageSize(ISSUE_PAGE)
  return useInfiniteQuery({
    queryKey: ['issues', 'pages', f, { projectId, size }],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/issues', {
          params: {
            query: {
              app_id: f.app_id,
              project_id: projectId ?? undefined,
              severity: f.severity,
              category: f.category,
              owasp: f.owasp,
              status: f.status ?? ['open'],
              assignee: f.assignee,
              confidence: f.confidence,
              q: f.q,
              within_hours: f.within_hours,
              sort: f.sort,
              limit: size,
              offset: pageParam,
            },
          },
        }),
      ),
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0)
      return loaded < last.total && last.items.length > 0 ? loaded : undefined
    },
    // Keep the rows on screen while a new filter loads, so the page doesn't jump.
    placeholderData: (prev) => prev,
  })
}

/** One action on many issues, in chunks of at most BULK_MAX. */
export async function sendBulk(
  action: BulkAction,
  ids: number[],
  reason = '',
  extra: BulkExtra = {},
): Promise<BulkResult> {
  const out: BulkResult = { action, changed: 0, skipped: [], scan_ids: [] }
  for (let i = 0; i < ids.length; i += BULK_MAX) {
    const r = await call(
      api.POST('/api/issues/bulk', {
        body: { action, ids: ids.slice(i, i + BULK_MAX), reason, ...extra },
      }),
    )
    out.changed += r.changed
    out.skipped = [...(out.skipped ?? []), ...(r.skipped ?? [])]
    out.scan_ids = [...(out.scan_ids ?? []), ...(r.scan_ids ?? [])]
  }
  return out
}

export function useBulkIssues() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: ({
      action,
      ids,
      reason = '',
      extra,
    }: {
      action: BulkAction
      ids: number[]
      reason?: string
      extra?: BulkExtra
    }) => sendBulk(action, ids, reason, extra),
    onSuccess: refresh,
  })
}
