// The Monitoring area's pages in one list: sidebar group, path, name, icon, subtitle, its views
// (places under it in the sidebar, or the filter bar's Show filter), which dropdowns the filter
// bar shows there (the project and the app come from the scope picker,
// lib/monitorScope, not from a dropdown), and whether the scope can narrow it. The sidebar, the
// breadcrumb, the tabs, the filter bar and the Ctrl+K command bar all read this list, so a new page
// is one entry here plus its route in src/App.tsx. Setup steps is a tab of Overview
// (MONITORING_SETUP), and /monitoring/setup still lands there.
// Uses: lucide-react, lib/monitorFilters (the type). Used by: pages/monitoring, lib/commandItems.
import {
  ArrowLeftRight,
  ChartLine,
  Clock,
  GitBranch,
  HeartPulse,
  LayoutGrid,
  type LucideIcon,
  TriangleAlert,
  Zap,
} from 'lucide-react'
import type { SourceFilter } from './monitorFilters'

export type MonitoringPageId =
  | 'overview'
  | 'detections'
  | 'changes'
  | 'heartbeats'
  | 'threats'
  | 'repo-updates'
  | 'coverage'
  | 'schedules'

export interface MonitoringTab {
  id: string
  label: string
}

export interface MonitoringPage {
  id: MonitoringPageId
  label: string
  /** One short line saying which question the page answers, only where pages could be mixed
   *  up (Detections, Changes, Threats). Never an explainer. */
  subtitle?: string
  Icon: LucideIcon
  /** The page's views, in ?tab=. Places (`places`) are entries under the page in the Monitoring
   *  sidebar; otherwise they only narrow one list, and are the Show filter of the filter bar. */
  tabs: MonitoringTab[]
  places?: boolean
  /** The source dropdowns of the filter bar here. */
  filters: SourceFilter[]
  /** Takes the full width (the ATT&CK map); other pages keep the usual reading width. */
  wide?: boolean
  /** Not a feed: no time range, search or severity to filter by. */
  noFilterBar?: boolean
  /** Only the search box: the page's rows have no time or severity. */
  searchOnly?: boolean
  /** What it shows belongs to the box or the whole install, so the scope picker can't narrow it;
   *  its header says so while a project or app is picked. */
  installWide?: boolean
}

export const MONITORING_GROUPS: { label: string; pages: MonitoringPage[] }[] = [
  {
    label: 'Live',
    pages: [
      {
        id: 'overview',
        label: 'Overview',
        Icon: ChartLine,
        tabs: [
          { id: 'status', label: 'Status' },
          { id: 'setup', label: 'Setup steps' },
        ],
        places: true,
        filters: [],
        noFilterBar: true,
      },
      {
        id: 'detections',
        label: 'Detections',
        subtitle: 'Events and changes on your box',
        Icon: Zap,
        tabs: [
          { id: 'new', label: 'New' },
          { id: 'expected', label: 'Expected' },
        ],
        filters: [],
        installWide: true,
      },
      {
        id: 'changes',
        label: 'Changes',
        subtitle: 'Changes to your apps’ DNS, certificates, headers and scripts',
        Icon: ArrowLeftRight,
        tabs: [
          { id: 'all', label: 'All' },
          { id: 'new', label: 'New' },
          { id: 'fixed', label: 'Fixed' },
          { id: 'back', label: 'Came back' },
          { id: 'app', label: 'App changes' },
          { id: 'hosting', label: 'Hosting changes' },
        ],
        filters: [],
      },
      {
        id: 'heartbeats',
        label: 'Heartbeats',
        Icon: HeartPulse,
        tabs: [],
        filters: [],
        noFilterBar: true,
      },
    ],
  },
  {
    label: 'Risk',
    pages: [
      {
        id: 'threats',
        label: 'Threats',
        subtitle: 'Known holes in something you run.',
        Icon: TriangleAlert,
        tabs: [
          { id: 'update', label: 'To update' },
          { id: 'no-fix', label: 'No fix yet' },
          { id: 'watching', label: 'Watching' },
          { id: 'fixed', label: 'Fixed' },
        ],
        filters: [],
      },
      {
        id: 'repo-updates',
        label: 'Repo updates',
        Icon: GitBranch,
        tabs: [
          { id: 'flagged', label: 'Flagged' },
          { id: 'packages', label: 'Packages' },
        ],
        filters: ['repo'],
      },
    ],
  },
  {
    label: 'Setup',
    pages: [
      {
        id: 'coverage',
        label: 'Coverage',
        Icon: LayoutGrid,
        tabs: [
          { id: 'map', label: 'Map' },
          { id: 'tactics', label: 'By tactic' },
          { id: 'tracked', label: "What's tracked" },
        ],
        places: true,
        filters: [],
        searchOnly: true,
        wide: true,
        installWide: true,
      },
      {
        id: 'schedules',
        label: 'Schedules',
        Icon: Clock,
        tabs: [
          { id: 'checks', label: 'Checks' },
          { id: 'uptime', label: 'Uptime' },
          { id: 'reports', label: 'Reports and audits' },
        ],
        places: true,
        filters: [],
        noFilterBar: true,
        installWide: true,
      },
    ],
  },
]

export const MONITORING_PAGES: MonitoringPage[] = MONITORING_GROUPS.flatMap((g) => g.pages)

export const monitoringPath = (id: MonitoringPageId) => `/monitoring/${id}`

/** Setup steps: a tab of Overview. */
export const MONITORING_SETUP = `${monitoringPath('overview')}?tab=setup`

export function monitoringPage(id: string | undefined): MonitoringPage | undefined {
  return MONITORING_PAGES.find((p) => p.id === id)
}
