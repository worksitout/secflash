// Which docs page the help button in the header opens: a table of app routes (react-router
// patterns, first match wins) to docs page ids. A route with no entry opens the docs front page.
// Uses: react-router (matchPath). Used by: components/HelpButton, its test (which checks every id exists).
import { matchPath } from 'react-router'

export const DOCS_FOR_ROUTE: [pattern: string, pageId: string][] = [
  ['/apps/:id/reports', 'reports'],
  ['/apps/:id/visuals', 'visuals'],
  ['/apps/:id/inventory', 'inventory'],
  ['/apps/:id/uptime', 'uptime'],
  ['/apps/:id/exposure', 're-exposure'],
  ['/apps/:id/settings', 'app-copies'],
  ['/servers/*', 'server-checks'],
  ['/cloud', 'cloud-accounts'],
  ['/protections', 'protections'],
  ['/settings/mcp', 'mcp'],
  ['/agent-prompts', 'pen-test-chain'],
  ['/monitoring/detections', 'detections'],
  ['/monitoring/heartbeats', 'heartbeats'],
  ['/monitoring/threats', 'threats'],
  ['/monitoring/schedules', 'schedules'],
  ['/issues/*', 'issues'],
  ['/reports/*', 'reports'],
  ['/alerts', 'alerts'],
  ['/settings/users', 'users-roles'],
  ['/settings/account', 'your-account'],
  ['/settings/notifications', 'alert-rules'],
  ['/settings/*', 'settings'],
]

/** The address the help button opens for the page at `pathname`. */
export function docsHref(pathname: string): string {
  const hit = DOCS_FOR_ROUTE.find(([pattern]) => matchPath(pattern, pathname))
  return hit ? `/docs/${hit[1]}` : '/docs'
}
