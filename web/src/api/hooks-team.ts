// React Query hooks for working issues together: the people an issue can go to, assign or
// unassign one issue and the notes on an issue. Names and ids only, never an email.
// Uses: @tanstack/react-query, src/api/client.ts, hooks (useRefreshAll). Used by: AssigneePicker,
// IssueTimeline, IssueBulkActions, IssueRow, IssuePage.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import { useRefreshAll } from './hooks'

export const usePeople = () =>
  useQuery({
    queryKey: ['people'],
    queryFn: () => call(api.GET('/api/issues/people')),
    staleTime: 60_000,
  })

/** Give one issue to a person, or take it back with null. */
export function useAssign(issueId: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (userId: number | null) =>
      call(
        api.PUT('/api/issues/{finding_id}/assignee', {
          params: { path: { finding_id: issueId } },
          body: { user_id: userId },
        }),
      ),
    onSuccess: refresh,
  })
}

export function useAddNote(issueId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (text: string) =>
      call(
        api.POST('/api/issues/{finding_id}/notes', {
          params: { path: { finding_id: issueId } },
          body: { text },
        }),
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['issue', issueId] }),
  })
}

export function useDeleteNote(issueId: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (noteId: number) =>
      call(
        api.DELETE('/api/issues/{finding_id}/notes/{note_id}', {
          params: { path: { finding_id: issueId, note_id: noteId } },
        }),
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['issue', issueId] }),
  })
}
