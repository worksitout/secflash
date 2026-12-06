// WatchModules: what is being watched, on Monitoring's Overview, one module per kind of thing and
// only for kinds the scope has: Sites, Repos, Servers, Hosting accounts. A module is one card: a
// quiet header (its count and the worst thing it has to say), column labels, then one row per
// thing linking to that thing's page. With all projects the rows sit under their project's name,
// which links to that project's scope; with one app the site also shows its 30-day strip. Servers
// and hosting accounts belong to no project, so under a project or app they say "Whole install".
// A module says Loading or that it couldn't load on its own, and one with nothing in it is hidden.
// Uses: react-router, lucide-react, hooks (useHome), hooks-cloud, hooks-detections,
// hooks-monitoring, hooks-servers, Ago, Logo, QueryError, UptimeStrip, ui/card, ui/skeleton,
// lib/monitorScope, lib/uptime, watched. Used by: OverviewPage.
import { ChevronRight, Cloud, GitBranch, Globe, type LucideIcon, Server } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useHome } from '@/api/hooks'
import { useCloud } from '@/api/hooks-cloud'
import { useDetections } from '@/api/hooks-detections'
import { useCodeWatch } from '@/api/hooks-monitoring'
import { useServers } from '@/api/hooks-servers'
import { Ago } from '@/components/Ago'
import { Logo } from '@/components/Logo'
import { type FailedQuery, QueryError, queryFailed } from '@/components/QueryError'
import { UptimeStrip } from '@/components/UptimeStrip'
import { Card } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { useMonitorScope, writeScopeParams } from '@/lib/monitorScope'
import { formatUptime } from '@/lib/uptime'
import { cn } from '@/lib/utils'
import {
  CERT_SOON_DAYS,
  type Group,
  type Headline,
  type HostingRow,
  type RepoRow,
  type ServerRow,
  type SiteRow,
  type Tone,
  byProject,
  hostingHeadline,
  hostingRows,
  repoRows,
  reposHeadline,
  serverRows,
  serversHeadline,
  siteRows,
  sitesHeadline,
} from './watched'

const TONE: Record<Tone, string> = {
  critical: 'text-critical-text',
  medium: 'text-medium-text',
  neutral: 'text-muted',
}

// The label row and every row share one template, so the columns line up.
const COLS = {
  sites: 'grid-cols-[minmax(0,1fr)_6rem_5rem_7rem_8rem_1rem]',
  repos: 'grid-cols-[minmax(0,1fr)_8rem_12rem_6rem_1rem]',
  servers: 'grid-cols-[minmax(0,1fr)_9rem_8rem_6rem_1rem]',
  hosting: 'grid-cols-[minmax(0,1fr)_9rem_6rem_1rem]',
}

const Quiet = ({ children }: { children: ReactNode }) => (
  <span className="text-muted">{children}</span>
)

/** The thing's name with its address or repo after it, on one line. */
function Name({ name, detail, icon }: { name: string; detail?: string; icon?: ReactNode }) {
  return (
    <span className="flex min-w-0 items-center gap-2">
      {icon}
      <span className="truncate font-medium">{name}</span>
      {detail && detail !== name && (
        <span className="truncate font-mono text-xs text-muted">{detail}</span>
      )}
    </span>
  )
}

interface ModuleProps<T> {
  title: string
  Icon: LucideIcon
  /** The queries the rows come from: until they answer the module says Loading. */
  queries: FailedQuery[]
  rows: T[] | undefined
  groups?: Group<T>[]
  headline?: Headline | null
  /** A word after the count, for a module the scope can't narrow. */
  note?: string
  cols: string
  labels: string[]
  rowKey: (row: T) => string | number
  rowTo: (row: T) => string
  cells: (row: T) => ReactNode
  /** Under a row, when the scope is one app. */
  under?: (row: T) => ReactNode
}

function Module<T>({
  title,
  Icon,
  queries,
  rows,
  groups,
  headline,
  note,
  cols,
  labels,
  rowKey,
  rowTo,
  cells,
  under,
}: ModuleProps<T>) {
  const [params] = useSearchParams()
  const failed = queries.some(queryFailed)
  if (rows && rows.length === 0) return null
  const head = (
    <div className="flex items-center gap-2 px-5 py-3">
      <Icon className="size-4 shrink-0 text-muted" aria-hidden />
      <h2 className="font-heading text-sm font-extrabold">{title}</h2>
      {rows && <span className="font-mono text-xs text-muted">{rows.length}</span>}
      {rows && note && <span className="text-xs text-muted">{note}</span>}
      {rows && headline && (
        <span className={cn('ml-auto text-sm font-medium', TONE[headline.tone])}>
          {headline.text}
        </span>
      )}
    </div>
  )
  if (!rows)
    return (
      <section aria-label={title}>
        <Card aria-busy={!failed || undefined}>
          {head}
          {failed ? (
            <QueryError
              bare
              query={queries}
              what={title.toLowerCase()}
              className="border-t border-line"
            />
          ) : (
            <div
              role="status"
              aria-label={`Loading ${title.toLowerCase()}`}
              className="border-t border-line"
            >
              {[0, 1].map((i) => (
                <div key={i} className="flex items-center gap-4 px-5 py-3">
                  <Skeleton className="h-4 w-1/3" />
                  <Skeleton className="ml-auto h-4 w-40" />
                </div>
              ))}
            </div>
          )}
        </Card>
      </section>
    )
  const list = (items: T[], label: string) => (
    <ul aria-label={label} className="divide-y divide-line border-t border-line">
      {items.map((row) => (
        <li key={rowKey(row)}>
          <Link
            to={rowTo(row)}
            className={cn(
              'grid items-center gap-4 px-5 py-2.5 text-sm text-fg no-underline hover:bg-active-hover',
              cols,
            )}
          >
            {cells(row)}
            <ChevronRight className="size-4 text-muted" aria-hidden />
          </Link>
          {under?.(row)}
        </li>
      ))}
    </ul>
  )
  return (
    <section aria-label={title}>
      <Card>
        {head}
        <div aria-hidden className={cn('grid gap-4 px-5 pb-2 text-xs text-muted', cols)}>
          {labels.map((l) => (
            <span key={l}>{l}</span>
          ))}
        </div>
        {(groups ?? [{ project: null, rows }]).map((g) =>
          g.project ? (
            <div key={g.project.id}>
              <Link
                to={{
                  search: `?${writeScopeParams(params, { projectId: g.project.id, appId: null })}`,
                }}
                title={`Show only ${g.project.name}`}
                className="block border-t border-line bg-raised px-5 py-1.5 text-xs font-medium text-muted no-underline hover:text-fg"
              >
                {g.project.name}
              </Link>
              {list(g.rows, `${title} in ${g.project.name}`)}
            </div>
          ) : (
            <div key="rest">{list(g.rows, title)}</div>
          ),
        )}
      </Card>
    </section>
  )
}

function Certificate({ days }: { days: number | null }) {
  if (days === null) return <Quiet>Not read</Quiet>
  if (days < 0) return <span className="text-critical-text">Expired</span>
  return (
    <span className={days <= CERT_SOON_DAYS ? 'text-medium-text' : undefined}>
      {days} {days === 1 ? 'day' : 'days'}
    </span>
  )
}

function siteCells(r: SiteRow) {
  return (
    <>
      <Name name={r.name} detail={r.host} />
      {!r.watched ? (
        <Quiet>Not watched</Quiet>
      ) : r.up === false ? (
        <span className="font-medium text-critical-text">Down</span>
      ) : r.up ? (
        <span className="text-ok-text">Up</span>
      ) : (
        <Quiet>No data yet</Quiet>
      )}
      {r.uptime30 === null ? <Quiet>No data yet</Quiet> : <span>{formatUptime(r.uptime30)}</span>}
      <Certificate days={r.sslDays} />
      {r.lastReport ? <Ago iso={r.lastReport} /> : <Quiet>No report yet</Quiet>}
    </>
  )
}

function CodeIssues({ open }: { open: RepoRow['open'] }) {
  if (!open.critical && !open.medium && !open.info) return <Quiet>None open</Quiet>
  return (
    <span className="flex gap-3">
      {open.critical > 0 && <span className="text-critical-text">{open.critical} critical</span>}
      {open.medium > 0 && <span className="text-medium-text">{open.medium} medium</span>}
      {open.info > 0 && <Quiet>{open.info} info</Quiet>}
    </span>
  )
}

function repoCells(r: RepoRow) {
  return (
    <>
      <Name name={r.name} detail={r.repo} />
      {r.lastScan ? <Ago iso={r.lastScan} /> : <Quiet>Not scanned yet</Quiet>}
      <CodeIssues open={r.open} />
      {r.advisories ? <span>{r.advisories}</span> : <Quiet>0</Quiet>}
    </>
  )
}

function serverCells(r: ServerRow) {
  return (
    <>
      <Name name={r.name} detail={r.host} />
      {r.healthFailed ? (
        <span className="text-critical-text">Reading failed</span>
      ) : r.healthAt ? (
        <Ago iso={r.healthAt} prefix="Read " />
      ) : (
        <Quiet>No reading yet</Quiet>
      )}
      {r.lastAudit ? <Ago iso={r.lastAudit} /> : <Quiet>No audit yet</Quiet>}
      {r.detections ? <span>{r.detections}</span> : <Quiet>{r.detections ?? 'Not read'}</Quiet>}
    </>
  )
}

function hostingCells(r: HostingRow) {
  return (
    <>
      <Name name={r.name} icon={<Logo id={r.provider} name={r.name} size="sm" />} />
      {r.failed ? (
        <span className="text-critical-text">Check failed</span>
      ) : r.checkedAt ? (
        <Ago iso={r.checkedAt} />
      ) : (
        <Quiet>Not checked yet</Quiet>
      )}
      {r.toFix ? <span>{r.toFix}</span> : <Quiet>0</Quiet>}
    </>
  )
}

export function WatchModules() {
  const scope = useMonitorScope()
  const home = useHome()
  const code = useCodeWatch()
  const servers = useServers()
  const detections = useDetections()
  const cloud = useCloud()
  const narrowed = scope.projectId !== null
  const outside = narrowed ? 'Whole install' : undefined

  const sites = home.data && siteRows(home.data, scope)
  const repos = home.data && code.data && repoRows(home.data, code.data, scope)
  const boxes = servers.data && serverRows(servers.data, detections.data?.items)
  const accounts = cloud.data && hostingRows(cloud.data)

  return (
    <div className="space-y-4">
      <Module
        title="Sites"
        Icon={Globe}
        queries={[home]}
        rows={sites}
        groups={sites && byProject(sites, scope, scope.projects)}
        headline={sites && sitesHeadline(sites)}
        cols={COLS.sites}
        labels={['Site', 'Now', '30 days', 'Certificate', 'Last report']}
        rowKey={(r) => r.id}
        rowTo={(r) => `/apps/${r.id}`}
        cells={siteCells}
        under={
          scope.appId === null
            ? undefined
            : (r) => <UptimeStrip days={r.days} className="px-5 pb-4" barClassName="h-6" />
        }
      />
      <Module
        title="Repos"
        Icon={GitBranch}
        queries={[home, code]}
        rows={repos}
        groups={repos && byProject(repos, scope, scope.projects)}
        headline={repos && reposHeadline(repos)}
        cols={COLS.repos}
        labels={['Repo', 'Last code scan', 'Open code issues', 'Advisories']}
        rowKey={(r) => r.id}
        rowTo={(r) => `/apps/${r.id}/code`}
        cells={repoCells}
      />
      <Module
        title="Servers"
        Icon={Server}
        queries={[servers]}
        rows={boxes}
        headline={boxes && serversHeadline(boxes)}
        note={outside}
        cols={COLS.servers}
        labels={['Server', 'Health', 'Last audit', 'Detections']}
        rowKey={(r) => r.id}
        rowTo={(r) => `/servers/${r.id}`}
        cells={serverCells}
      />
      <Module
        title="Hosting accounts"
        Icon={Cloud}
        queries={[cloud]}
        rows={accounts}
        headline={accounts && hostingHeadline(accounts)}
        note={outside}
        cols={COLS.hosting}
        labels={['Account', 'Last check', 'To fix']}
        rowKey={(r) => r.provider}
        rowTo={(r) => `/cloud?part=accounts&account=${r.provider}`}
        cells={hostingCells}
      />
    </div>
  )
}
