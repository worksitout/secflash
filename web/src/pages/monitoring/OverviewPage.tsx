// Monitoring Overview (/monitoring/overview), two tabs. Status: first what is being watched, one
// module per kind of thing (WatchModules), then where everything stands right now inside the
// picked scope (lib/monitorScope),
// one plain line each for threats, open issues, uptime, this server, hosting accounts and attack
// detection (the host watch's own state), every one from real data and linking to its page. What isn't set up says so and links
// to Setup steps; nothing here says "all clear". A line whose data hasn't come says Loading or
// Couldn't load, on its own, and never reads as not set up. Under it, the critical and medium issues
// that appeared in the last 7 days and are still open. Setup steps (?tab=setup): see SetupSteps.
// Uses: react-router, hooks (useHome), hooks-cloud, hooks-detections, hooks-monitoring,
// hooks-servers, hooks-threats, Ago, ui/card, lib/detections, lib/monitorFeed, lib/monitorFilters,
// lib/monitoringPages, lib/monitorScope, MonitoringLayout (MonitoringFrame), MonitorRows,
// SetupSteps, WatchModules, threatText, useMonitorView. Used by: src/App.tsx routes.
import { ChevronRight } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useHome } from '@/api/hooks'
import { useCloud } from '@/api/hooks-cloud'
import { useDetections } from '@/api/hooks-detections'
import { useMonitorFeed } from '@/api/hooks-monitoring'
import { useServers } from '@/api/hooks-servers'
import { useThreatSummary } from '@/api/hooks-threats'
import type { HomeData, ThreatSummary } from '@/api/types'
import { Ago } from '@/components/Ago'
import { Card } from '@/components/ui/card'
import { watchLine } from '@/lib/detections'
import { CHANGE_LABEL, changeRows } from '@/lib/monitorFeed'
import { DEFAULT_MONITOR_FILTERS, filterRows } from '@/lib/monitorFilters'
import { MONITORING_SETUP, monitoringPath } from '@/lib/monitoringPages'
import { useMonitorScope } from '@/lib/monitorScope'
import { MonitoringFrame } from './MonitoringLayout'
import { MonitorRows } from './MonitorRows'
import { SetupSteps } from './SetupSteps'
import { MATCHING_OFF, threatHeadline } from './threatText'
import { WatchModules } from './WatchModules'
import { useMonitorView } from './useMonitorView'

const SETUP = MONITORING_SETUP
const LATEST = 8

function Line({ label, value, to }: { label: string; value: ReactNode; to: string }) {
  return (
    <li>
      <Link
        to={to}
        className="flex items-center gap-4 px-5 py-3 text-sm text-fg no-underline hover:bg-active-hover"
      >
        <span className="w-44 shrink-0 text-muted">{label}</span>
        <span className="min-w-0 flex-1 font-medium">{value}</span>
        <ChevronRight className="size-4 shrink-0 text-muted" aria-hidden />
      </Link>
    </li>
  )
}

/** What a line says until its data is here. A failed call isn't the same as nothing set up. */
const unread = (q: { isError?: boolean }) => (q.isError ? 'Couldn’t load' : 'Loading')

function threatsText(s: ThreatSummary): string {
  if (s.sync_off) return MATCHING_OFF
  if (!s.inventory_items) return 'Nothing to compare yet'
  return threatHeadline(s)
}

function issuesText(home: HomeData): string {
  if (!home.apps.length) return 'No apps yet'
  const count = (key: 'critical' | 'medium') =>
    home.apps.reduce((sum, a) => sum + a.open_issues[key], 0)
  return `${count('critical')} critical, ${count('medium')} medium`
}

function uptimeText(home: HomeData): string {
  const watched = home.apps.filter((a) => a.uptime.available)
  if (!watched.length) return 'Not watching any app yet'
  const down = watched.filter((a) => a.uptime.healthy === false).length
  return down ? `${down} of ${watched.length} down` : `${watched.length} up`
}

function Latest() {
  const feed = useMonitorFeed()
  // The default filters are the last 7 days.
  const rows = filterRows(changeRows(feed.data ?? []), DEFAULT_MONITOR_FILTERS)
    .filter((r) => r.status === 'open' && r.kind !== CHANGE_LABEL.fixed && r.severity !== 'info')
    .slice(0, LATEST)
  const none = feed.data
    ? 'No new critical or medium issues in the last 7 days.'
    : feed.isError
      ? 'Couldn’t load the latest issues.'
      : 'Loading'
  return (
    <section aria-labelledby="latest-title" className="space-y-3">
      <h2 id="latest-title" className="text-lg">
        New in the last 7 days
      </h2>
      <MonitorRows rows={rows} label="New in the last 7 days" empty={none} />
    </section>
  )
}

function Status() {
  const threats = useThreatSummary()
  const all = useHome()
  const { appId } = useMonitorScope()
  // Home answers for the picked project; with one app picked, its lines count that app only.
  const home = {
    ...all,
    data: all.data && {
      ...all.data,
      apps: all.data.apps.filter((a) => appId === null || a.app.id === appId),
    },
  }
  const cloud = useCloud()
  const servers = useServers()
  const detections = useDetections()
  const watch = detections.data?.state
  const box = servers.data?.find((s) => s.is_local)
  const hosting = cloud.data?.filter((c) => c.connected && c.hosting !== false)
  const findings = hosting?.reduce((sum, c) => sum + c.findings.length, 0) ?? 0
  return (
    <>
      <WatchModules />
      <Card>
        <ul aria-label="Where things stand" className="divide-y divide-line">
          <Line
            label="Threats"
            value={threats.data ? threatsText(threats.data) : unread(threats)}
            to={threats.data?.inventory_items === 0 ? SETUP : monitoringPath('threats')}
          />
          <Line
            label="Open issues"
            value={home.data ? issuesText(home.data) : unread(home)}
            to="/issues"
          />
          <Line
            label="Uptime"
            value={home.data ? uptimeText(home.data) : unread(home)}
            to={home.data && !home.data.apps.length ? SETUP : '/apps'}
          />
          <Line
            label="This server"
            value={
              !servers.data ? (
                unread(servers)
              ) : box?.health_at ? (
                <Ago iso={box.health_at} prefix="Read " />
              ) : (
                'No reading yet'
              )
            }
            to={!servers.data ? '/servers' : box ? `/servers/${box.id}` : SETUP}
          />
          <Line
            label="Hosting accounts"
            value={
              !hosting
                ? unread(cloud)
                : hosting.length
                  ? `${hosting.length} connected, ${findings} ${findings === 1 ? 'finding' : 'findings'}`
                  : 'None connected'
            }
            to={hosting && !hosting.length ? SETUP : '/cloud?part=accounts'}
          />
          <Line
            label="Attack detection"
            value={watch ? watchLine(watch) : unread(detections)}
            to={watch?.reason === 'not_set_up' ? SETUP : monitoringPath('detections')}
          />
        </ul>
      </Card>
      <Latest />
    </>
  )
}

export default function MonitoringOverviewPage() {
  const view = useMonitorView('overview')
  return (
    <MonitoringFrame view={view}>
      {view.tab === 'setup' ? <SetupSteps /> : <Status />}
    </MonitoringFrame>
  )
}
