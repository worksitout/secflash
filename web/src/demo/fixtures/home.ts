// GET /api/home: the top fixes, each app with its summary, and the recent events, for the project
// picked in the sidebar.
// Uses: api/types, demo/fixtures (apps, events, findings, world). Used by: demo/routes.
import type { HomeData } from '@/api/types'
import { appOut, appSummary } from './apps'
import { eventList } from './events'
import { openFindings } from './findings'
import { APP_BASES } from './world'

export function homeData(q: URLSearchParams): HomeData {
  const project = q.get('project_id')
  const apps = APP_BASES.filter((a) => !project || String(a.project_id) === project)
  const ids = apps.map((a) => a.id)
  return {
    top_fixes: openFindings()
      .filter((f) => ids.includes(f.app_id))
      .slice(0, 3),
    apps: apps.map((a) => ({ ...appSummary(a.id), app: appOut(a.id) })),
    events: eventList(new URLSearchParams({ limit: '10', ...(project ? { project_id: project } : {}) })),
  }
}
