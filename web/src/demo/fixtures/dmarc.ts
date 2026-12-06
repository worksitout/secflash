// The demo's DMARC reports for harborgoods.example (all three apps share the domain): the report
// mailbox, five services sending as the domain and two unknown senders, each with a daily rate, so
// the 7, 30 and 90 day views add up. Unknown senders use documentation addresses.
// Uses: api/hooks-dmarc (types), demo/fixtures (time, world). Used by: demo/routes.
import type { DmarcData, DmarcMailbox, DmarcSender } from '@/api/hooks-dmarc'
import { ago, dayAgo } from './time'
import { DOMAIN } from './world'

interface Source {
  name: string
  known: boolean
  service: boolean
  where: string
  addresses: number
  country: string
  /** Messages a day, and the share of them aligned and passed (0 to 1). */
  perDay: number
  spf: number
  dkim: number
  passed: number
  /** How the failed ones ended: quarantine, delivered or forwarded. */
  ends: 'quarantine' | 'forwarded'
  /** Only on these days back (from, to); every day when left out. */
  days?: [number, number]
}

const SOURCES: Source[] = [
  {
    name: 'Google Workspace',
    known: true,
    service: true,
    where: '',
    addresses: 38,
    country: 'US',
    perDay: 1014,
    spf: 0.997,
    dkim: 0.997,
    passed: 0.997,
    ends: 'forwarded',
  },
  {
    name: 'SendGrid',
    known: true,
    service: true,
    where: '',
    addresses: 4,
    country: 'US',
    perDay: 374,
    spf: 1,
    dkim: 1,
    passed: 1,
    ends: 'quarantine',
  },
  {
    name: 'Mailchimp',
    known: true,
    service: true,
    where: '',
    addresses: 11,
    country: 'US',
    perDay: 114,
    spf: 0,
    dkim: 0.988,
    passed: 0.988,
    ends: 'quarantine',
  },
  {
    name: 'Zendesk',
    known: true,
    service: true,
    where: '',
    addresses: 6,
    country: 'US',
    perDay: 37,
    spf: 0.975,
    dkim: 0,
    passed: 0.975,
    ends: 'quarantine',
  },
  {
    name: 'Stripe',
    known: true,
    service: true,
    where: '',
    addresses: 3,
    country: 'US',
    perDay: 28,
    spf: 0,
    dkim: 1,
    passed: 1,
    ends: 'quarantine',
  },
  {
    name: '',
    known: false,
    service: false,
    where: '203.0.113.43',
    addresses: 1,
    country: 'DE',
    perDay: 467,
    spf: 0,
    dkim: 0,
    passed: 0,
    ends: 'quarantine',
    days: [9, 7],
  },
  {
    name: '',
    known: false,
    service: false,
    where: '2001:db8:4f::/48',
    addresses: 9,
    country: 'NL',
    perDay: 102,
    spf: 0,
    dkim: 0,
    passed: 0,
    ends: 'quarantine',
    days: [5, 0],
  },
]

const REPORTERS: [string, number][] = [
  ['Google', 3.2],
  ['Microsoft', 1.9],
  ['Yahoo', 0.9],
  ['Comcast', 0.4],
  ['Mail.ru', 0.3],
  ['Orange', 0.2],
  ['GMX', 0.1],
]

function activeDays(s: Source, days: number): number[] {
  const [from, to] = s.days ?? [days - 1, 0]
  const out = []
  for (let d = Math.min(from, days - 1); d >= to; d--) out.push(d)
  return out
}

function sender(s: Source, days: number): DmarcSender | null {
  const on = activeDays(s, days)
  if (on.length === 0) return null
  const messages = s.perDay * on.length
  const passed = Math.round(messages * s.passed)
  const failed = messages - passed
  return {
    name: s.name,
    known: s.known,
    service: s.service,
    where: s.where,
    addresses: s.addresses,
    country: s.country,
    messages,
    passed,
    spf_aligned: Math.round(messages * s.spf),
    dkim_aligned: Math.round(messages * s.dkim),
    failed,
    forwarded: s.ends === 'forwarded' ? failed : 0,
    quarantined: s.ends === 'quarantine' ? failed : 0,
    rejected: 0,
    delivered: s.ends === 'forwarded' ? failed : 0,
    first_failed: failed ? dayAgo(on[0]) : null,
    last_failed: failed ? dayAgo(on[on.length - 1]) : null,
  }
}

export function dmarcOf(days: number): DmarcData {
  const senders = SOURCES.map((s) => sender(s, days)).filter((s): s is DmarcSender => s !== null)
  senders.sort((a, b) => b.messages - a.messages)
  const daily = []
  for (let d = days - 1; d >= 0; d--) {
    let passed = 0
    let failed = 0
    for (const s of SOURCES) {
      if (!activeDays(s, days).includes(d)) continue
      // A little day-to-day wobble so the bars don't look drawn with a ruler.
      const n = Math.round(s.perDay * (0.85 + 0.3 * (((d * 7 + s.perDay) % 10) / 10)))
      const ok = Math.round(n * s.passed)
      passed += ok
      failed += n - ok
    }
    daily.push({ day: dayAgo(d), passed, failed })
  }
  const messages = senders.reduce((n, s) => n + s.messages, 0)
  const passed = senders.reduce((n, s) => n + s.passed, 0)
  const reporters = REPORTERS.map(([org, perDay]) => ({ org, reports: Math.round(perDay * days) }))
  return {
    days,
    domain: DOMAIN,
    mailbox: {
      host: `imap.${DOMAIN}`,
      folder: 'DMARC',
      read_at: ago(0.7),
      read_status: 'ok',
      read_error: '',
    },
    reports_ever: Math.round(7 * 90),
    reports: reporters.reduce((n, r) => n + r.reports, 0),
    providers: reporters.length,
    messages,
    passed,
    failed: messages - passed,
    known: senders.filter((s) => s.known).length,
    unknown: senders.filter((s) => !s.known).length,
    daily,
    senders,
    reporters,
  }
}

export const DMARC_MAILBOX: DmarcMailbox = {
  host: `imap.${DOMAIN}`,
  port: 993,
  username: 'dmarc-reports',
  password_set: true,
  folder: 'DMARC',
  every_hours: 1,
  move_done: true,
  alert_unknown: true,
  read_at: ago(0.7),
  read_status: 'ok',
  read_error: '',
  read_new: 3,
  test_status: null,
  test_at: null,
  test_message: '',
}
