// HomePage (/): the first-run checklist until it is done or hidden, a line while an MCP call waits
// for an admin's OK, "Alert delivery"
// (ReachBlock: one line when all is fine), top 3 fixes (worst first), the
// apps as the same rows the Apps page has (AppAccordion: a row opens in place for scores, open
// issues, uptime strip and SSL days left; pending apps keep Approve; 25 apps, then Load more), and
// the recent events. All from GET /api/home; a failed load shows an error with Retry.
// The header keeps New report as its main action, with Add app (the pop-up) beside it.
// With a project picked in the switcher, Home is that project's page: ProjectHeader (its mark,
// name and description) takes the place of the "Home" title, the content below is the
// same, kept to the project. The old /?tab=settings opens the Project settings page.
// Uses: AddAppDialog, Ago, hooks.useHome, hooks-projects, lib/project, ProjectHeader,
// FirstRunChecklist, McpWaitingOnHome (Ask-first calls waiting), ReachBlock, ThreatsLine, AppAccordion, IssueRow,
// EmptyState, QueryError, skeletons. Used by: src/App.tsx routes.
import { Globe } from 'lucide-react'
import { type ReactNode, useMemo, useState } from 'react'
import { Link, Navigate, useSearchParams } from 'react-router'
import { useHome } from '@/api/hooks'
import { useProjects } from '@/api/hooks-projects'
import type { AppSummary } from '@/api/types'
import { AppAccordion, AppRowsSkeleton } from '@/components/AppAccordion'
import { AddAppButton } from '@/components/AddAppDialog'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { ThreatsLine } from '@/pages/monitoring/ThreatsLine'
import { McpWaitingOnHome } from '@/pages/mcp/WaitingBanner'
import { FirstRunChecklist } from '@/components/FirstRunChecklist'
import { IssueRow } from '@/components/IssueRow'
import { NewScanButton } from '@/components/NewScanDialog'
import { PageHeader } from '@/components/PageHeader'
import { QueryError, queryFailed } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { Ago } from '@/components/Ago'
import { useProject } from '@/lib/project'
import { ProjectHeader } from './ProjectHeader'
import { ReachBlock } from './ReachBlock'

export default function HomePage() {
  const home = useHome()
  const apps = home.data?.apps
  const fixes = home.data?.top_fixes
  const events = home.data?.events
  const [openId, setOpenId] = useState<number | null>(null)
  const summaries = useMemo(
    () => new Map<number, AppSummary>((home.data?.apps ?? []).map((s) => [s.app.id, s])),
    [home.data],
  )
  const rows = useMemo(() => (home.data?.apps ?? []).map((s) => s.app), [home.data])
  // The picked project, once the list has it; All projects (or a project just deleted) has none.
  const { projectId } = useProject()
  const project = useProjects().data?.find((p) => p.id === projectId)
  const [params] = useSearchParams()
  const header = (actions?: ReactNode) =>
    project ? (
      <ProjectHeader project={project} actions={actions} />
    ) : (
      <PageHeader title="Home" actions={actions} />
    )

  // The Settings tab Home had is the Project settings page now.
  if (params.get('tab') === 'settings') return <Navigate to="/project-settings" replace />

  if (apps?.length === 0) {
    return (
      <div className="max-w-5xl space-y-8">
        {header()}
        <FirstRunChecklist />
        <EmptyState
          icon={Globe}
          title="Add your first app"
          text="A website, or a GitHub repo on its own."
          action={<AddAppButton />}
        />
      </div>
    )
  }

  if (queryFailed(home)) {
    return (
      <div className="max-w-5xl">
        {project ? <div className="mb-6">{header()}</div> : header()}
        <div className="mb-4">
          <ThreatsLine />
        </div>
        <QueryError query={home} what="the home page" />
      </div>
    )
  }

  return (
    <div className="max-w-5xl space-y-8">
      {header(
        <div className="flex items-center gap-2">
          <AddAppButton variant="secondary" />
          <NewScanButton disabled={!apps?.length} />
        </div>,
      )}

      <FirstRunChecklist />

      <McpWaitingOnHome />

      <ReachBlock />

      <section>
        <h2 className="mb-3 text-heading">Top fixes</h2>
        {home.isLoading && <ListSkeleton rows={3} />}
        {fixes?.length === 0 && (
          <StateNote tone="good">Nothing to fix. New problems show up here.</StateNote>
        )}
        {fixes && fixes.length > 0 && (
          <Card>
            {fixes.map((i) => (
              <IssueRow key={i.id} issue={i} />
            ))}
          </Card>
        )}
      </section>

      <section>
        <h2 className="mb-3 text-heading">Apps</h2>
        {home.isLoading && <AppRowsSkeleton rows={3} />}
        {rows.length > 0 && (
          <AppAccordion
            apps={rows}
            summaries={summaries}
            openId={openId}
            onToggle={(id) => setOpenId((cur) => (cur === id ? null : id))}
          />
        )}
      </section>

      <section>
        <h2 className="mb-3 text-heading">Recent events</h2>
        {home.isLoading && <ListSkeleton rows={4} />}
        {events?.length === 0 && <p className="text-sm text-muted">No events yet.</p>}
        {events && events.length > 0 && (
          <Card>
            {events.map((e) => (
              <div
                key={e.id}
                className="flex items-center gap-4 border-b border-line px-5 py-3 text-sm last:border-b-0"
              >
                <span className="min-w-0 flex-1 truncate">{e.message}</span>
                {e.app_id !== null && (
                  <Link to={`/apps/${e.app_id}/overview`} className="text-xs text-muted">
                    Open app
                  </Link>
                )}
                <span className="w-28 shrink-0 text-right text-xs text-muted">
                  <Ago iso={e.at} />
                </span>
              </div>
            ))}
          </Card>
        )}
      </section>
    </div>
  )
}
