// The demo's heartbeats: Harbor's nightly database backup (down: no ping since yesterday, the alert
// on the Alerts page), the shop's order export every 15 minutes (up, with its run time), the image
// queue worker (late, inside its grace), a weekly log cleanup on the server (paused) and a new
// sitemap job (no ping yet). Filtered by the scope's project or app like the API.
// Uses: api/hooks-heartbeats (types), demo/fixtures (time, world). Used by: demo/routes.
import type { Heartbeat, HeartbeatList } from '@/api/hooks-heartbeats'
import { ago, ahead, daysAgo } from './time'
import {
  appName,
  CONTENT,
  DOCS,
  projectName,
  SERVER_ID,
  SERVER_NAME,
  SHOP,
  STOREFRONT,
} from './world'

function beat(
  id: number,
  name: string,
  project: number,
  link: { app?: number; server?: boolean },
  every: number,
  grace: number,
  rest: Partial<Heartbeat>,
): Heartbeat {
  return {
    id,
    name,
    project_id: project,
    project_name: projectName(project),
    app_id: link.app ?? null,
    app_name: link.app ? appName(link.app) : '',
    server_id: link.server ? SERVER_ID : null,
    server_name: link.server ? SERVER_NAME : '',
    every_minutes: every,
    grace_minutes: grace,
    paused: false,
    state: 'up',
    reason: '',
    due_at: null,
    down_at: null,
    last_ping_at: null,
    last_start_at: null,
    last_fail_at: null,
    last_duration_s: null,
    pings: 0,
    created_at: daysAgo(40),
    ...rest,
  }
}

const HEARTBEATS = (): Heartbeat[] => [
  beat(1, 'Nightly database backup', STOREFRONT, { server: true }, 1440, 60, {
    state: 'down',
    reason: 'missed',
    last_ping_at: ago(27.5),
    last_start_at: ago(27.7),
    last_duration_s: 742,
    due_at: ago(3.5),
    down_at: ago(2.5),
    pings: 39,
  }),
  beat(2, 'Order export', STOREFRONT, { app: SHOP }, 15, 10, {
    last_ping_at: ago(0.1),
    last_start_at: ago(0.12),
    last_duration_s: 48,
    due_at: ahead(0.15),
    down_at: ahead(0.32),
    pings: 3804,
  }),
  beat(3, 'Image resize worker', STOREFRONT, { app: SHOP }, 5, 10, {
    state: 'late',
    last_ping_at: ago(0.12),
    due_at: ago(0.04),
    down_at: ahead(0.12),
    pings: 11020,
  }),
  beat(4, 'Weekly log cleanup', STOREFRONT, { server: true }, 10080, 360, {
    state: 'paused',
    paused: true,
    last_ping_at: daysAgo(9),
    pings: 5,
  }),
  beat(5, 'Docs sitemap rebuild', CONTENT, { app: DOCS }, 1440, 120, {
    state: 'new',
    created_at: ago(1),
  }),
]

export function heartbeatList(q: URLSearchParams): HeartbeatList {
  const project = Number(q.get('project_id')) || null
  const app = Number(q.get('app_id')) || null
  return {
    ping_base: 'https://secflash.harborgoods.example/api/hb/',
    reachable: true,
    heartbeats: HEARTBEATS().filter(
      (h) => (project === null || h.project_id === project) && (app === null || h.app_id === app),
    ),
  }
}
