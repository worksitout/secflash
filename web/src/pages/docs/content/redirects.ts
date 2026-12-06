// Old docs addresses and where they open now, so links in the app, in reports, in the API's texts
// and in people's bookmarks keep working after pages moved, merged or split. A page id that no
// longer exists moves whole (its anchor goes along unless the target names one); an anchor whose
// section moved to another page moves on its own.
// Uses: nothing. Used by: DocsPage, content tests (every target resolves).

/** Old page id: where it opens now ("page" or "page#anchor"). */
export const PAGE_MOVES: Record<string, string> = {
  'own-computer': 'install',
  'server-file-changes': 'host-watch',
  'server-protections': 'protections#server-page',
  'free-protections': 'guide-site',
  'alert-drill': 'test-alert',
}

/** "page#anchor" whose section moved: where it opens now. */
export const ANCHOR_MOVES: Record<string, string> = {
  'check-as-you-write#before-you-start': 'check-as-you-write#hooks',
  'check-as-you-write#claude-code': 'check-as-you-write#get-the-prompt',
  'check-as-you-write#cursor': 'check-as-you-write#get-the-prompt',
  'check-as-you-write#other-agents': 'check-as-you-write#get-the-prompt',
  'check-as-you-write#no-agent': 'check-as-you-write#get-the-prompt',
  'introduction#where-things-are': 'where-things-are',
  'introduction#project-settings': 'where-things-are',
  'quickstart#before-you-start': 'install',
  'issues#confidence': 'confidence',
  'issues#trends': 'trends',
  'issues#timeline': 'trends',
  'issues#changes': 'trends',
  'issues#site-content-watch': 'site-watch',
  'issues#reports': 'reports',
  'issues#pdf': 'reports',
  'issues#compare': 'reports',
  'alerts#where': 'alert-channels',
  'alerts#drill': 'test-alert#test-alert',
  'alerts#unopened': 'test-alert',
  'alerts#still-open': 'test-alert',
  'alert-drill#drill': 'test-alert#test-alert',
  'first-hour#alert-drill': 'first-hour#test-alert',
  'alerts#reach': 'alert-reach',
  'alerts#uptime': 'uptime',
  'alerts#heartbeat': 'secflash-down',
  'checks#dependency-risk': 'dependency-risk',
  'checks#repo-scan': 'code-scan',
  'checks#hosting-accounts': 'cloud-accounts',
  'checks#repo-settings': 'cloud-accounts',
  'checks#github': 'connect-repo',
  'checks#gitlab-bitbucket': 'connect-repo',
  'checks#github-issues': 'issue-trackers',
  'checks#pull-request-reviews': 'issue-trackers',
  'checks#linear-jira': 'issue-trackers',
  'server-inside-checks#host-watch': 'host-watch',
  'mcp#connect-string': 'mcp-connect',
  'mcp#agent-skill': 'agent-skill',
  'mcp#run-from-ci': 'ci',
  'mcp#metrics': 'metrics',
}

/** Where an old address opens now, or null when it still resolves where it is. `has` says whether
    a page exists, or with an anchor whether that page has it. */
export function docRedirect(
  pageId: string,
  hash: string,
  has: (page: string, anchor?: string) => boolean,
): string | null {
  const moved = hash ? ANCHOR_MOVES[`${pageId}#${hash}`] : undefined
  if (moved && !has(pageId, hash)) return `/docs/${moved}`
  if (has(pageId)) return null
  const target = PAGE_MOVES[pageId]
  if (!target) return null
  return `/docs/${target}${hash && !target.includes('#') ? `#${hash}` : ''}`
}
