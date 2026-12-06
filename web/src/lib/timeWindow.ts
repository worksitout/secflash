// The "how recent" filter shared by the Issues and Reports lists: all time, last 24 hours, 7 days or
// 30 days, kept in the URL as ?time=24h|7d|30d and sent to the API as within_hours.
// Uses: nothing. Used by: lib/issueFilters, lib/scanFilters, Issues and Scans pages.
export const TIME_WINDOWS = [
  ['', 'All time'],
  ['24h', 'Last 24 hours'],
  ['7d', 'Last 7 days'],
  ['30d', 'Last 30 days'],
] as const

const HOURS: Record<string, number> = { '24h': 24, '7d': 24 * 7, '30d': 24 * 30 }

/** The API's within_hours for a time window, or undefined for all time (or an unknown value). */
export const windowHours = (time: string): number | undefined => HOURS[time]
