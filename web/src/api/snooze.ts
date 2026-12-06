// Snooze and reopen as plain calls, not hooks: the Undo on a toast runs after its row has left the
// page, when a hook's callbacks would no longer fire. Everything goes through the bulk action, one
// issue or many; a refused one throws with the API's reason.
// Uses: src/api/hooks-issues (sendBulk), api/expected (what showing an issue depends on).
// Used by: components/IssueSnooze, IssueBulkActions, pages/issues/IssuePage.
import { ApiError } from './client'
import { ISSUE_KEYS, refresh } from './expected'
import { sendBulk } from './hooks-issues'

/** Hides the issues until the day (YYYY-MM-DD). Throws when none changed, with why. */
export async function snoozeIssues(ids: number[], until: string, reason = ''): Promise<void> {
  const r = await sendBulk('snooze', ids, reason, { until })
  refresh(ISSUE_KEYS)
  if (!r.changed && r.skipped?.length) throw new ApiError(409, r.skipped[0].reason)
}

/** Opens snoozed issues again now (the Undo of a snooze). */
export async function reopenIssues(ids: number[]): Promise<void> {
  await sendBulk('reopen', ids)
  refresh(ISSUE_KEYS)
}
