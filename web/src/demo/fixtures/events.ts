// The activity log: reports, findings' changes and what people and the AI assistant did, newest
// first, with the filters and paging the Logs page sends.
// Uses: api/types, demo/fixtures (findings, scan-plan, team, time, world).
// Used by: demo/fixtures/home, demo/routes.
import type { AppEvent } from '@/api/types'
import { SEEDS, timeline } from './findings'
import { finishedAt, SCAN_PLANS, startedAt } from './scan-plan'
import { nameOf, PEOPLE_BY_NAME } from './team'
import { ago } from './time'
import { appBase, SHOP } from './world'

const FINDING_EVENT: Record<string, string> = {
  first_seen: 'new_issue',
  fixed: 'issue_fixed',
  came_back: 'issue_came_back',
  ignored: 'issue_ignored',
  marked_expected: 'issue_marked_expected',
}

type Draft = Omit<AppEvent, 'id'>

const base = (at: string, kind: string, message: string, app: number | null): Draft => ({
  at,
  app_id: app,
  app_name: app ? appBase(app).name : '',
  kind,
  message,
  actor: 'system',
  user_id: null,
  user_name: '',
  data: {},
})

const byPerson = (at: string, kind: string, message: string, app: number | null, id = 1): Draft => ({
  ...base(at, kind, message, app),
  actor: 'user',
  user_id: id,
  user_name: nameOf(id),
})

const byMcp = (at: string, kind: string, message: string, app: number | null): Draft => ({
  ...byPerson(at, kind, message, app),
  actor: 'mcp',
})

const scanEvents = SCAN_PLANS.flatMap((p): Draft[] => {
  const name = p.kind === 'recheck' ? 'recheck' : p.kind
  const started =
    p.trigger === 'manual'
      ? byPerson(startedAt(p), 'scan_started', `${name} scan started`, p.app)
      : base(startedAt(p), 'scan_started', `${name} scan started`, p.app)
  return [started, base(finishedAt(p), 'scan_finished', `${name} scan finished`, p.app)]
})

const findingEvents = SEEDS.flatMap((s) =>
  timeline(s).flatMap((e): Draft[] => {
    const kind = FINDING_EVENT[e.kind]
    return kind ? [{ ...base(e.at, kind, s.title, s.app), data: { finding_id: s.id } }] : []
  }),
)

const people: Draft[] = [
  byPerson(ago(0.5), 'login', 'Logged in', null),
  byMcp(ago(26), 'mcp', 'Claude read the open issues of Harbor Shop', SHOP),
  byMcp(ago(26.1), 'recheck_started', 'Claude asked to re-check Content security policy missing', SHOP),
  byPerson(ago(30), 'login', 'Logged in', null, 2),
  byPerson(ago(92), 'recheck_started', 'recheck scan started', SHOP),
  byPerson(ago(120), 'mcp_token_added', 'MCP token "Claude Code" added', null),
  byPerson(ago(400), 'settings_changed', 'Weekly digest turned on', null),
  byPerson(ago(960), 'invite_created', 'Invite link created', null),
]

const EVENTS: AppEvent[] = [...scanEvents, ...findingEvents, ...people]
  .sort((a, b) => a.at.localeCompare(b.at))
  .map((e, i) => ({ ...e, id: i + 1 }))
  .reverse()

/** GET /api/events. */
export function eventList(q: URLSearchParams): AppEvent[] {
  const kinds = q.getAll('kind')
  const actors = q.getAll('actor')
  const users = q.getAll('user_id')
  const text = (q.get('q') ?? '').toLowerCase()
  const hits = EVENTS.filter((e) => {
    if (kinds.length && !kinds.includes(e.kind)) return false
    if (actors.length && !actors.includes(e.actor)) return false
    if (users.length && !users.includes(String(e.user_id))) return false
    if (q.get('app_id') && String(e.app_id) !== q.get('app_id')) return false
    if (q.get('project_id') && e.app_id !== null) {
      if (String(appBase(e.app_id).project_id) !== q.get('project_id')) return false
    }
    return !text || e.message.toLowerCase().includes(text)
  })
  const offset = Number(q.get('offset') ?? 0)
  return hits.slice(offset, offset + Number(q.get('limit') ?? 25))
}

export const PEOPLE = PEOPLE_BY_NAME
