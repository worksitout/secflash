// DmarcSenders: the "Who sends mail as <domain>" table of the DMARC reports. One row per sender:
// a service SecFlash knows (its logo), a server of the domain's own that passes DMARC, or an
// unknown sender (an address or network), with its messages, the share aligned for SPF and DKIM,
// the share that passed DMARC, and what happened to the rest. Under it, the mail providers that
// sent the reports.
// Uses: hooks-dmarc (types), Logo, SeverityBadge (SeverityDot), ui/card, lib/utils.
// Used by: DmarcSection.
import type { DmarcData, DmarcSender } from '@/api/hooks-dmarc'
import { Logo } from '@/components/Logo'
import { SeverityDot } from '@/components/SeverityBadge'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { cn } from '@/lib/utils'

const TOP_REPORTERS = 5
const num = (n: number) => n.toLocaleString('en-GB')

/** "99.7%", "100%", "0%". */
export function share(part: number, whole: number): string {
  if (whole <= 0) return '0%'
  const p = (100 * part) / whole
  if (p >= 100) return '100%'
  if (p <= 0) return '0%'
  return `${Math.min(99.9, Math.max(0.1, Math.round(p * 10) / 10))}%`
}

const shortDay = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    timeZone: 'UTC',
  })

/** ", 18 to 20 Nov", ", 30 Nov to 2 Dec" or ", on 20 Nov". */
function when(s: DmarcSender): string {
  if (!s.first_failed || !s.last_failed) return ''
  const last = shortDay(s.last_failed)
  if (s.first_failed === s.last_failed) return `, on ${last}`
  const first = shortDay(s.first_failed)
  const sameMonth = s.first_failed.slice(0, 7) === s.last_failed.slice(0, 7)
  return `, ${sameMonth ? first.split(' ')[0] : first} to ${last}`
}

/** What happened to the messages that failed DMARC, in a few words. */
export function restText(s: DmarcSender): string {
  if (s.failed === 0) return 'None'
  if (s.forwarded === s.failed) return `${num(s.failed)} forwarded, then failed`
  const parts: [number, string][] = [
    [s.quarantined, 'sent to quarantine'],
    [s.rejected, 'rejected'],
    [s.delivered, 'delivered anyway'],
  ]
  const kept = parts.filter(([n]) => n > 0)
  if (s.passed === 0 && kept.length === 1) return `All ${num(kept[0][0])} ${kept[0][1]}${when(s)}`
  return kept.map(([n, words]) => `${num(n)} ${words}`).join(', ')
}

function passSeverity(s: DmarcSender): 'ok' | 'medium' | 'critical' {
  if (!s.known) return 'critical'
  return s.passed >= 0.98 * s.messages ? 'ok' : 'medium'
}

function SenderName({ s }: { s: DmarcSender }) {
  const addresses = s.addresses > 1 ? `${num(s.addresses)} addresses` : ''
  const sub = (s.known ? [addresses, s.country] : [s.where, addresses, s.country]).filter(Boolean)
  return (
    <span className="flex items-center gap-3">
      <Logo name={s.service ? s.name : undefined} kind={s.known ? 'email' : 'hosting'} size="sm" />
      <span>
        <span className="block">{s.known ? s.name : 'Unknown sender'}</span>
        {sub.length > 0 && (
          <span className="block font-mono text-xs font-normal text-muted">{sub.join(' · ')}</span>
        )}
      </span>
    </span>
  )
}

function Aligned({ part, whole }: { part: number; whole: number }) {
  return (
    <td
      className={cn(
        'px-5 py-3 text-right align-top font-mono text-xs',
        part === 0 && whole > 0 && 'text-medium-text',
      )}
    >
      {share(part, whole)}
    </td>
  )
}

function Reporters({ reporters }: { reporters: DmarcData['reporters'] }) {
  if (reporters.length === 0) return null
  const top = reporters.slice(0, TOP_REPORTERS)
  const rest = reporters.slice(TOP_REPORTERS)
  const restCount = rest.reduce((n, r) => n + r.reports, 0)
  const items = top.map((r) => `${r.org} ${num(r.reports)}`)
  if (rest.length) items.push(`${rest.length} others ${num(restCount)}`)
  return (
    <div className="flex flex-wrap items-center gap-x-2 rounded-b-lg border-t border-line bg-subhead px-5 py-2.5 text-meta text-muted">
      <span>Reports from:</span>
      {items.map((text, i) => (
        <span key={text} className="contents">
          {i > 0 && <span aria-hidden>·</span>}
          <span className="text-fg">{text}</span>
        </span>
      ))}
    </div>
  )
}

export function DmarcSenders({ data }: { data: DmarcData }) {
  const n = data.senders.length
  return (
    <Card className="overflow-x-auto bg-card">
      <CardHeader>
        <CardTitle>Who sends mail as {data.domain}</CardTitle>
        <span className="text-xs text-muted">
          {n} {n === 1 ? 'sender' : 'senders'}, last {data.days} days
        </span>
      </CardHeader>
      <table aria-label="Sending services" className="w-full text-left text-table">
        <thead className="text-meta text-muted">
          <tr className="border-b border-line">
            <th scope="col" className="px-5 py-2.5 font-medium">
              Sent by
            </th>
            <th scope="col" className="px-5 py-2.5 text-right font-medium">
              Messages
            </th>
            <th scope="col" className="px-5 py-2.5 text-right font-medium">
              SPF aligned
            </th>
            <th scope="col" className="px-5 py-2.5 text-right font-medium">
              DKIM aligned
            </th>
            <th scope="col" className="px-5 py-2.5 font-medium">
              Passed DMARC
            </th>
            <th scope="col" className="px-5 py-2.5 font-medium">
              What happened to the rest
            </th>
          </tr>
        </thead>
        <tbody>
          {data.senders.map((s) => (
            <tr key={`${s.name}|${s.where}`} className="border-b border-line last:border-b-0">
              <td className="px-5 py-3 align-top font-medium text-fg">
                <SenderName s={s} />
              </td>
              <td className="px-5 py-3 text-right align-top font-mono text-xs">
                {num(s.messages)}
              </td>
              <Aligned part={s.spf_aligned} whole={s.messages} />
              <Aligned part={s.dkim_aligned} whole={s.messages} />
              <td className="px-5 py-3 align-top">
                <span className="inline-flex items-center gap-1.5">
                  <SeverityDot severity={passSeverity(s)} />
                  <span className="font-mono text-xs">{share(s.passed, s.messages)}</span>
                </span>
              </td>
              <td className="px-5 py-3 align-top text-muted">{restText(s)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Reporters reporters={data.reporters} />
    </Card>
  )
}
