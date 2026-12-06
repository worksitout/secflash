// Mark as expected, as plain calls rather than hooks: the Undo on a toast runs after its row has
// left the page, when a hook's callbacks would no longer fire. Issues go through the bulk action
// (a report row is many findings); server and Cloud results go to /api/expected by what they are,
// and a detection by its id.
// Uses: src/api/client, hooks-issues (sendBulk), lib/queryClient.
// Used by: components/MarkExpected, components/ResultRow, IssueBulkActions,
// pages/monitoring/DetectionParts.
import { queryClient } from '@/lib/queryClient'
import { ApiError, api, call } from './client'
import { sendBulk } from './hooks-issues'

/** What showing an issue depends on. */
export const ISSUE_KEYS = [
  'apps',
  'home',
  'issues',
  'issue',
  'scans',
  'scan',
  'events',
  'projects',
  'report',
  'monitor-feed',
]
const RESULT_KEYS = ['server-audit', 'cloud', 'events']
const DETECTION_KEYS = ['detections', 'events']

export function refresh(keys: string[]) {
  for (const key of keys) void queryClient.invalidateQueries({ queryKey: [key] })
}

/** Marks issues as expected or brings them back. Throws when none of them changed, with why. */
export async function setIssuesExpected(ids: number[], expected: boolean): Promise<void> {
  const r = await sendBulk(expected ? 'expect' : 'reopen', ids)
  if (!r.changed && r.skipped?.length) throw new ApiError(409, r.skipped[0].reason)
  refresh(ISSUE_KEYS)
}

export interface ResultItem {
  check_id: string
  location: string
}

/** `scope` is "server:<id>" or "cloud:<provider>". */
export async function setResultExpected(
  scope: string,
  item: ResultItem,
  expected: boolean,
): Promise<void> {
  await call(
    api.POST('/api/expected', {
      body: { scope, check_id: item.check_id, location: item.location, expected },
    }),
  )
  refresh(RESULT_KEYS)
}

/** Marks one detection as expected or brings it back. The same thing seen again stays quiet. */
export async function setDetectionExpected(id: number, expected: boolean): Promise<void> {
  await call(
    api.POST('/api/detections/{detection_id}/expected', {
      params: { path: { detection_id: id } },
      body: { expected },
    }),
  )
  refresh(DETECTION_KEYS)
}
