// Alert channel rules in words, for Settings → Notifications: the default rule (every alert, right
// away), a one-line summary of a rule ("2 apps · 3 kinds · critical only · quiet 22:00–07:00 ·
// 1 message per 15 min"), what a channel is holding back, and the time zones to pick from.
// Pure functions, no React. Uses: api/types, lib/integrationTypes (types).
// Used by: NotificationsTab, ChannelRuleDialog and their tests.
import type { ChannelRule, ChannelRules } from '@/api/types'
import type { AlertChannel } from '@/lib/integrationTypes'

export const CHANNEL_NAMES: Record<AlertChannel, string> = {
  email: 'Email',
  ntfy: 'ntfy',
  telegram: 'Telegram',
  webhook: 'Webhook',
  slack: 'Slack',
  discord: 'Discord',
  teams: 'Teams',
  matrix: 'Matrix',
  googlechat: 'Google Chat',
  pagerduty: 'PagerDuty',
}

export const DEFAULT_RULE: ChannelRule = {
  all_apps: true,
  app_ids: [],
  kinds: null,
  min_severity: null,
  quiet_start: null,
  quiet_end: null,
  quiet_tz: null,
  rate_minutes: 0,
}

export const FLOOR_LABEL: Record<string, string> = {
  any: 'Any severity',
  medium: 'Medium and up',
  critical: 'Critical only',
}

/** The editable part of a channel's rule (what the API takes back). */
export function editable(rule: ChannelRules['rule']): ChannelRule {
  return {
    all_apps: rule.all_apps ?? true,
    app_ids: rule.app_ids ?? [],
    kinds: rule.kinds ?? null,
    min_severity: rule.min_severity ?? null,
    quiet_start: rule.quiet_start ?? null,
    quiet_end: rule.quiet_end ?? null,
    quiet_tz: rule.quiet_tz ?? null,
    rate_minutes: rule.rate_minutes ?? 0,
  }
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

/** The rule in one line. The default says so plainly. */
export function ruleSummary(rule: ChannelRule, serverTz: string): string {
  const parts = [
    rule.all_apps !== false ? 'All apps' : plural(rule.app_ids?.length ?? 0, 'app'),
    rule.kinds == null ? 'every kind that is on' : plural(rule.kinds.length, 'kind'),
    FLOOR_LABEL[rule.min_severity ?? 'any'].toLowerCase(),
  ]
  if (rule.quiet_start && rule.quiet_end)
    parts.push(`quiet ${rule.quiet_start}–${rule.quiet_end} (${rule.quiet_tz ?? serverTz})`)
  if (rule.rate_minutes) parts.push(`1 message per ${rule.rate_minutes} min`)
  return parts.join(' · ')
}

/** "3 alerts waiting until 07:00 (quiet hours)", or '' when nothing waits. */
export function heldText(ch: ChannelRules, timeText: (iso: string) => string): string {
  if (!ch.held) return ''
  const n = plural(ch.held, 'alert')
  const until = ch.rule.holding_until
  if (!until) return `${n} waiting, going out shortly`
  const why = ch.rule.holding_because === 'quiet' ? 'quiet hours' : 'rate limit'
  return `${n} waiting until ${timeText(until)} (${why})`
}

/** Time zone names for the quiet hours picker: the browser's list, the server's first. */
export function timeZones(serverTz: string): string[] {
  let all: string[]
  try {
    all = Intl.supportedValuesOf('timeZone')
  } catch {
    all = [] // an older browser: the server's zone only
  }
  return [serverTz, ...all.filter((z) => z !== serverTz)]
}
