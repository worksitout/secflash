// Words for a queued report's place in the queue and its rough wait, from the API's
// queue_position and eta_seconds ("3rd in queue, done in about 6 min"). The estimate is a median
// of past runs, so it always reads "about"; without one only the place is shown.
// Uses: nothing. Used by: components/report/RunProgress, components/ScanRow.

export function ordinal(n: number): string {
  const tens = n % 100
  if (tens >= 11 && tens <= 13) return `${n}th`
  const suffix = { 1: 'st', 2: 'nd', 3: 'rd' }[n % 10] ?? 'th'
  return `${n}${suffix}`
}

/** "under a minute", "about 6 min" (rounded up), "about 2 h" (past 90 min, to the hour). */
export function aboutTime(seconds: number): string {
  if (seconds < 60) return 'under a minute'
  const mins = Math.ceil(seconds / 60)
  if (mins <= 90) return `about ${mins} min`
  return `about ${Math.round(mins / 60)} h`
}

/** "Next in queue, done in about 2 min" / "3rd in queue" / "" when the API sent no place. */
export function queueSpotText(
  position: number | null | undefined,
  etaSeconds: number | null | undefined,
): string {
  if (position == null) return ''
  const place = position <= 1 ? 'Next in queue' : `${ordinal(position)} in queue`
  return etaSeconds == null ? place : `${place}, done in ${aboutTime(etaSeconds)}`
}
