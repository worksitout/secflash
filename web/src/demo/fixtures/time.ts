// Dates for the demo: everything is measured back from the moment the page loads, so the demo never
// looks old.
// Uses: nothing. Used by: every file in demo/fixtures.
const HOUR = 3_600_000
/** One moment for all of it, so what's built at different times lines up. */
const LOADED = Date.now()

/** The time `hours` ago, as the API writes it. A negative number is in the future. */
export const ago = (hours: number) => new Date(LOADED - hours * HOUR).toISOString()

/** The time `days` ago. */
export const daysAgo = (days: number) => ago(days * 24)

/** The time `hours` from now. */
export const ahead = (hours: number) => ago(-hours)

/** The calendar day `days` ago, as YYYY-MM-DD. */
export const dayAgo = (days: number) => daysAgo(days).slice(0, 10)

/** How many hours ago an ISO time was. */
export const hoursSince = (iso: string) => (Date.now() - Date.parse(iso)) / HOUR
