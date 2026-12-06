// Test data for the Cloud page: the four groups as GET /api/cloud/overview sends them. By default
// the repo groups and the servers have nothing to show, and the account settings group follows the
// hosting rows a test passes, as the API counts them.
// Uses: api/hooks-cloud (types). Used by: the Cloud page's tests.
import type { CloudOverview, CloudProvider } from '@/api/hooks-cloud'

const TO_FIX = new Set(['critical', 'medium'])

export const NOTHING = { state: 'nothing' as const, to_fix: 0, read_at: null, unchecked: [] }

export function accountsOf(rows: CloudProvider[]): CloudOverview['accounts'] {
  const connected = rows.filter((r) => r.connected)
  const count = connected
    .flatMap((r) => r.findings)
    .filter((f) => TO_FIX.has(f.severity)).length
  return {
    state: connected.length === 0 ? 'nothing' : count ? 'issues' : 'clear',
    to_fix: count,
    read_at: connected[0]?.checked_at ?? null,
    note: connected.length === 0 ? 'No hosting account connected.' : '',
    unchecked: [],
    providers: [],
  }
}

export function overviewOf(
  rows: CloudProvider[],
  over: Partial<CloudOverview> = {},
): CloudOverview {
  return {
    setup_files: { ...NOTHING, note: 'No app has a repo connected.', parts: [] },
    containers: {
      ...NOTHING,
      note: 'No app has a repo connected.',
      files: 0,
      issues: [],
      images: [],
    },
    accounts: accountsOf(rows),
    servers: { ...NOTHING, note: 'No server added.', servers: [] },
    ...over,
  }
}
