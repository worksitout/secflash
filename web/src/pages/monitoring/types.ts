// The shape of Monitoring's rows: one row type for changes, repo updates and detections, so the
// list, the filters and the charts treat them alike. Every row names its source: an app, repo,
// server, hosting account or threat feed.
// Uses: api/types, api/hooks-detections and api/hooks-monitoring (types), lib/monitorFilters.
// Used by: pages/monitoring, lib/monitorCharts, lib/monitorFeed.
import type { Detection } from '@/api/hooks-detections'
import type { ReviewRow } from '@/api/hooks-monitoring'
import type { Severity } from '@/api/types'
import type { FilterableRow } from '@/lib/monitorFilters'

export type SourceType = 'app' | 'repo' | 'server' | 'cloud' | 'feed'

export interface MonitorSource {
  type: SourceType
  name: string
  project: string
}

export interface MonitorRow extends FilterableRow {
  id: string
  severity: Severity
  source: MonitorSource
  /** A second fact for the meta line, such as the commit. */
  detail?: string
  /** A short mono chip at the end of the row: its SF code. */
  tag?: string
  /** What happened: New, Fixed or Came back, as a mono chip before the title. */
  kind?: string
  /** A repo update's short commit. */
  commit?: string
  /** A repo update about packages (the Packages tab). */
  packages?: boolean
  /** The issue's own page, linked from the row's panel. */
  href?: string
  /** The issue behind the row, which the panel reads. */
  issueId?: number
  /** The same when it can be marked as expected. */
  findingId?: number
  /** That issue's status now. */
  status?: string
  /** A change to the app itself (no issue behind it): the value at the last look and now. */
  change?: { old: string; new: string }
  /** A pull request review (no issue behind it): what the change added, or why it couldn't run. */
  review?: ReviewRow
  /** What the host watch saw (no issue behind it either). */
  detection?: Detection
}
