// Alerts-page filters <-> URL query string (?kind=app_down&app=2&unseen=1), and the API query they
// turn into. Defaults (everything) leave the URL clean, like the Issues and Scans filters.
// Uses: api/hooks-alerts (AlertQuery type). Used by: AlertsPage and its tests.
import type { AlertQuery } from '@/api/hooks-alerts'

export interface AlertFilterState {
  kind: string
  app: string
  /** "1" shows unseen alerts only. */
  unseen: string
}

export const DEFAULT_ALERT_FILTERS: AlertFilterState = { kind: '', app: '', unseen: '' }

const KEYS = Object.keys(DEFAULT_ALERT_FILTERS) as (keyof AlertFilterState)[]

export function readAlertFilters(params: URLSearchParams): AlertFilterState {
  const f = { ...DEFAULT_ALERT_FILTERS }
  for (const k of KEYS) f[k] = params.get(k) ?? DEFAULT_ALERT_FILTERS[k]
  if (f.unseen !== '1') f.unseen = ''
  if (f.app && !/^\d+$/.test(f.app)) f.app = ''
  return f
}

export function writeAlertFilters(f: AlertFilterState): URLSearchParams {
  const params = new URLSearchParams()
  for (const k of KEYS) if (f[k] && f[k] !== DEFAULT_ALERT_FILTERS[k]) params.set(k, f[k])
  return params
}

export function isAlertFiltered(f: AlertFilterState): boolean {
  return KEYS.some((k) => f[k] !== DEFAULT_ALERT_FILTERS[k])
}

export function alertQuery(f: AlertFilterState): AlertQuery {
  return {
    kind: f.kind ? [f.kind] : undefined,
    app_id: f.app ? Number(f.app) : undefined,
    unseen: f.unseen === '1' || undefined,
  }
}
