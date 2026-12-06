// Issue filters and sort <-> URL query string (?severity=critical&category=email&status=open&app=2
// &owasp=A05&assignee=me&confidence=weak,plausible&q=csp&time=7d&sort=newest; assignee is me, none
// or a user id; confidence is one or more levels (lib/confidence), unknown words dropped; time is
// when the issue was first found, see lib/timeWindow;
// owasp is an OWASP Top 10 category id, upper-cased, and dropped when it isn't one).
// Defaults (status open, worst first, nothing else) leave the URL clean so links to /issues stay
// short. The sort is not a filter: it never counts as "filtered" and survives Clear filters.
// from=app marks the list as opened from an app (an Overview tile): the shell keeps that app's
// sidebar and the page shows the way back (issuesFromApp, writeFilters' fromApp).
// Uses: lib/confidence. Used by: Issues page and its tests, ShellLayout.
import { readConfidence, writeConfidence } from '@/lib/confidence'

// The OWASP Top 10 ids A01 to A10 (lib/issueCodes has their names; not imported here, so the
// shell doesn't load the code catalogue).
const OWASP_ID = /^A(0[1-9]|10)$/

export interface IssueFilterState {
  severity: string
  category: string
  status: string
  assignee: string
  app: string
  owasp: string
  /** The confidence levels picked, comma-joined in the fixed order; '' for all. */
  confidence: string
  time: string
  q: string
  sort: string
}

export const SORTS = [
  ['worst', 'Worst first'],
  ['newest', 'Newest first'],
  ['oldest', 'Oldest first'],
  ['app', 'By app'],
] as const

export const DEFAULT_FILTERS: IssueFilterState = {
  severity: '',
  category: '',
  status: 'open',
  assignee: '',
  app: '',
  owasp: '',
  confidence: '',
  time: '',
  q: '',
  sort: 'worst',
}

const KEYS = Object.keys(DEFAULT_FILTERS) as (keyof IssueFilterState)[]

export function readFilters(params: URLSearchParams): IssueFilterState {
  const get = (k: keyof IssueFilterState) => params.get(k) ?? DEFAULT_FILTERS[k]
  const sort = get('sort')
  const owaspAsked = get('owasp').toUpperCase()
  const owasp = OWASP_ID.test(owaspAsked) ? owaspAsked : ''
  return {
    severity: get('severity'),
    category: get('category'),
    status: get('status') || 'open',
    assignee: get('assignee'),
    app: get('app'),
    owasp,
    confidence: writeConfidence(readConfidence(get('confidence'))),
    time: get('time'),
    q: get('q'),
    sort: SORTS.some(([s]) => s === sort) ? sort : 'worst',
  }
}

/** The filters as a query string; `fromApp` keeps the "opened from an app" mark while an app
 * is still picked. */
export function writeFilters(f: IssueFilterState, fromApp = false): URLSearchParams {
  const params = new URLSearchParams()
  for (const k of KEYS) {
    if (f[k] && f[k] !== DEFAULT_FILTERS[k]) params.set(k, f[k])
  }
  if (fromApp && f.app) params.set('from', 'app')
  return params
}

/** The app id when the Issues list was opened from that app (/issues?app=ID&from=app), else null. */
export function issuesFromApp(pathname: string, search: string): number | null {
  if (pathname !== '/issues') return null
  const q = new URLSearchParams(search)
  const app = q.get('app') ?? ''
  return q.get('from') === 'app' && /^\d+$/.test(app) ? Number(app) : null
}

export function isFiltered(f: IssueFilterState): boolean {
  return KEYS.some((k) => k !== 'sort' && f[k] !== DEFAULT_FILTERS[k])
}

/** The filters cleared, the sort kept. */
export function cleared(f: IssueFilterState): IssueFilterState {
  return { ...DEFAULT_FILTERS, sort: f.sort }
}
