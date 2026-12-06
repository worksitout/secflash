// Short names for the generated API shapes, so pages import one place.
// Uses: src/api/schema.d.ts. Used by: pages and components.
import type { components } from './schema'

type S = components['schemas']
export type App = S['AppOut']
export type Finding = S['FindingOut']
export type FindingDetail = S['FindingDetail']
export type Scan = S['ScanOut']
/** One scan with each of its checks (GET /api/scans/:id): the report's progress and Run details. */
export type ScanDetail = S['ScanDetail']
export type ScanJob = S['ScanJobOut']
export type AppEvent = S['EventOut']
export type CheckResult = S['CheckResultOut']
export type User = S['UserOut']
/** The New scan pop-up's speed page list (GET /api/apps/:id/speed/pages). */
export type SpeedPages = S['SpeedPagesOut']
export type Threat = S['ThreatOut']
export type ThreatMatch = S['ThreatMatchOut']
export type ThreatSummary = S['ThreatSummary']
export type ThreatPackage = S['ThreatPackageOut']
export type ThreatAdvisory = S['ThreatAdvisoryOut']
export type ScheduleBoard = S['ScheduleBoard']
export type ScheduleCheck = S['ScheduleCheck']
export type ScheduleUptime = S['ScheduleUptime']
export type Severity = 'critical' | 'medium' | 'info' | 'ok'

export const CATEGORIES = [
  'speed',
  'security',
  'privacy',
  'uptime',
  'email',
  'scripts',
  'code',
  'store',
  're',
] as const

/** Display names for categories whose key isn't a plain word. */
export const CATEGORY_LABEL: Record<string, string> = { re: 'Exposure', store: 'Store rules' }

// Shapes of the endpoints that return free-form JSON (the API types them as plain objects).
export type Alert = S['AlertOut']
export type AlertRules = S['RulesOut']
export type AlertTopics = S['TopicsOut']
export type AlertTopicGroup = S['TopicGroup']
export type AlertTopic = S['TopicOut']
export type AlertTexts = S['AlertTextsOut']
export type AlertTextGroup = S['AlertTextGroup']
export type AlertText = S['AlertTextOut']
export type ChannelRules = S['ChannelOut']
export type ChannelRule = S['RuleIn']

export interface UptimeDay {
  date: string
  down_minutes: number
}
export interface UptimeData {
  available: boolean
  known?: boolean
  healthy?: boolean
  error?: string
  last_check?: string | null
  response_time_ms?: number | null
  errors?: string[]
  /** Fractions from 0 to 1. */
  uptime?: Record<'24h' | '7d' | '30d', number | null>
  days?: UptimeDay[]
  recent?: { timestamp: string; success: boolean; response_time_ms: number }[]
  /** The range asked for (?days=7|30|90): its uptime and average response time. Gatus keeps
   *  response times for 30 days, so a 90-day range has response_days 30. */
  period?: {
    days: UptimeDays
    uptime: number | null
    response_time_ms: number | null
    response_days: number
  }
}
/** The ranges the app's uptime card offers. */
export type UptimeDays = 7 | 30 | 90

export interface SpeedRunPoint {
  at: string
  scan_id: number | null
  score: number | null
  lcp_ms: number | null
  fcp_ms: number | null
  tbt_ms: number | null
  cls: number | null
  si_ms: number | null
  total_bytes: number | null
}
export interface SpeedOpportunity {
  id: string
  title: string
  savings_ms: number
  display: string
}
export interface SpeedPage {
  url: string
  latest: (SpeedRunPoint & { run_scores?: number[]; opportunities?: SpeedOpportunity[] }) | null
  history: SpeedRunPoint[]
}
/** One CrUX metric as Google returns it (we only read p75). */
export interface CruxMetric {
  percentiles?: { p75?: number | string }
}
export type CruxMetrics = Record<string, CruxMetric>
export interface SpeedData {
  strategy: string
  pages: SpeedPage[]
  crux: { origin?: CruxMetrics | null; pages?: Record<string, CruxMetrics | null> } | null
  skipped: string | null
  errors: string[]
  checked_at: string | null
}

export interface Scores {
  security: number | null
  speed: number | null
  uptime: number | null
  email: number | null
  re_exposure: number | null
  overall: number | null
}
/** What one Overview tile is based on (GET /api/apps/:id/summary, basis). */
export interface TileBasis {
  /** When its checks last ran, and in which scan. */
  at: string | null
  scan_id: number | null
  /** Open issues the tile's score counts. */
  open?: number
  /** Score change between the last two scans, and the older one's id. */
  delta?: number
  since_scan_id?: number
  /** The speed tile: which device the score is from. */
  strategy?: string | null
}
/** What a score rests on (GET /api/home and /api/apps/:id/summary, score_basis): how many of
 * the group's checks looked in the report it stands on, or why there is no score. */
export interface ScoreBasisInfo {
  ran?: number
  of?: number
  no_score?: string
  scan_id: number
}
export type ScoreKey = 'security' | 'speed' | 'email' | 're_exposure'
export interface AppSummary {
  app_id: number
  scores: Scores
  score_basis?: Partial<Record<ScoreKey, ScoreBasisInfo>>
  /** Set while the site's firewall blocks the page visit. */
  visit_block?: S['VisitBlock'] | null
  /** Only on one app's summary, not on Home. */
  basis?: Record<'security' | 'speed' | 'email' | 're_exposure' | 'ssl', TileBasis>

  open_issues: { critical: number; medium: number; info: number }
  uptime: {
    available: boolean
    healthy: boolean | null
    uptime_30d: number | null
    days: UptimeDay[]
  }
  ssl_days_left: number | null
  email_verdict: string | null
}
export interface HomeData {
  top_fixes: Finding[]
  apps: (AppSummary & { app: App })[]
  events: AppEvent[]
}

/** GET /api/apps/:id/trends: one point per finished report, daily uptime and time to fix. */
export type TrendGroup = 'security' | 'exposure' | 'speed' | 'email'
export type ScorePoint = { scan_id: number; at: string } & Record<TrendGroup, number | null>
export interface OpenPoint {
  scan_id: number
  at: string
  critical: number
  medium: number
  info: number
}
export interface FixStats {
  count: number
  median_days: number | null
  average_days: number | null
}
export interface TrendsData {
  days: number
  reports: number
  scores: ScorePoint[]
  open_issues: OpenPoint[]
  uptime: {
    available: boolean
    days: { date: string; percent: number | null }[]
    percent: number | null
    covers_days: number
  }
  time_to_fix: {
    overall: FixStats
    by_severity: Record<'critical' | 'medium' | 'info', FixStats>
    oldest_open_critical_days: number | null
  }
}

export interface SettingsData {
  values: Record<string, string>
  secrets_set: Record<string, boolean>
}
