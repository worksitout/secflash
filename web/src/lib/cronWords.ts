// cronWords: a cron schedule in plain words when it is a simple one (every N minutes, every hour,
// every day at a time, every Monday, a day of the month), and the cron text as written when it is
// not. Cron times are UTC on Vercel, so the words say so.
// Uses: nothing. Used by: pages/cloud/CronJobs.
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']

const num = (s: string, max: number) => (/^\d{1,2}$/.test(s) && Number(s) <= max ? Number(s) : null)
const pad = (n: number) => String(n).padStart(2, '0')
const plural = (n: number, one: string) => (n === 1 ? `every ${one}` : `every ${n} ${one}s`)

export function cronWords(cron: string): string {
  const parts = cron.trim().split(/\s+/)
  if (parts.length !== 5) return cron
  const [min, hour, dom, month, dow] = parts
  if (month !== '*') return cron
  const step = /^\*\/(\d{1,2})$/.exec(min)
  if (step && hour === '*' && dom === '*' && dow === '*' && Number(step[1]) > 0) {
    return plural(Number(step[1]), 'minute')
  }
  if (min === '*' && hour === '*' && dom === '*' && dow === '*') return 'every minute'
  const m = num(min, 59)
  if (m === null) return cron
  if (hour === '*' && dom === '*' && dow === '*') {
    return m === 0 ? 'every hour' : `every hour at :${pad(m)}`
  }
  const h = num(hour, 23)
  if (h === null) return cron
  const at = `${pad(h)}:${pad(m)} UTC`
  if (dom === '*' && dow === '*') return `every day at ${at}`
  const d = num(dow, 7)
  if (dom === '*' && d !== null) return `every ${DAYS[d % 7]} at ${at}`
  const day = num(dom, 31)
  if (dow === '*' && day !== null && day > 0) return `on day ${day} of every month at ${at}`
  return cron
}
