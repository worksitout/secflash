// EmailSection: SPF, DMARC, DKIM and MX rows (found or missing) with the plain-English verdict from
// the latest email_dns result, and the open email issues (CAA and DNSSEC, dns.*, are on Domain;
// what the DMARC reports raise is in DmarcSection).
// Uses: Ago, hooks.useIssues, lib/results, IssueList, IssueSearch (matchesSearch), SeverityBadge,
// EmptyState. Used by: EmailPage.
import { Mail } from 'lucide-react'
import { useIssues } from '@/api/hooks'
import type { CheckResult } from '@/api/types'
import { EmptyState } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import { matchesSearch } from '@/components/IssueSearch'
import { SeverityDot } from '@/components/SeverityBadge'
import { CardSkeleton } from '@/components/skeletons'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Ago } from '@/components/Ago'
import { DMARC_CHECKS } from './DmarcSection'
import { type EmailDnsData, resultOf } from '@/lib/results'

interface Row {
  name: string
  found: boolean
  detail: string
  /** A found record can still be weak (a DMARC policy of none). */
  weak?: boolean
  /** How bad it is when the record is missing. */
  missing: 'medium' | 'info'
}

export function emailRows(d: EmailDnsData): Row[] {
  const spf = d.spf ?? []
  const dmarc = d.dmarc ?? []
  const dkim = d.dkim_selectors_found ?? []
  const mx = d.mx ?? []
  return [
    { name: 'SPF', found: spf.length > 0, missing: 'medium', detail: spf[0] ?? 'No v=spf1 record' },
    {
      name: 'DMARC',
      found: dmarc.length > 0,
      missing: 'medium',
      weak: dmarc.length > 0 && (d.dmarc_policy ?? 'none') === 'none',
      detail: dmarc[0] ?? 'No v=DMARC1 record',
    },
    {
      name: 'DKIM',
      found: dkim.length > 0,
      missing: 'info',
      detail: dkim.length
        ? `Key found at selector${dkim.length > 1 ? 's' : ''}: ${dkim.join(', ')}`
        : 'No key at the common selectors. Add your own selector in App settings.',
    },
    {
      name: 'MX',
      found: mx.length > 0,
      missing: 'info',
      detail: mx.length ? mx.join(', ') : 'No mail servers (the domain does not receive email)',
    },
  ]
}

export function EmailSection({
  appId,
  results,
  loading,
  search = '',
}: {
  appId: number
  results: CheckResult[] | undefined
  loading: boolean
  /** The page's issue search (title or location). */
  search?: string
}) {
  const issues = useIssues({ app_id: appId, category: ['email'] })
  return (
    <section id="email" className="scroll-mt-6 space-y-3" aria-labelledby="email-h">
      <h2 id="email-h" className="text-heading">
        Spoofing protection
      </h2>
      <EmailChecks results={results} loading={loading} />
      <IssueList
        items={issues.data?.items.filter(
          (i) =>
            !i.check_id.startsWith('dns.') &&
            !i.check_id.startsWith(DMARC_CHECKS) &&
            matchesSearch(i, search),
        )}
        loading={issues.isLoading}
        query={issues}
        searched={search}
        emptyText="No open email issues."
      />
    </section>
  )
}

export function EmailChecks({
  results,
  loading,
}: {
  results: CheckResult[] | undefined
  loading?: boolean
}) {
  if (loading) return <CardSkeleton lines={4} />
  // No results and not loading: the load failed and the page shows that error.
  if (!results) return null
  const r = resultOf<EmailDnsData>(results, 'email_dns')
  if (!r || r.data.skipped)
    return (
      <EmptyState
        icon={Mail}
        title="No email checks yet"
        text={
          r?.data.skipped
            ? `Email checks do not apply here: ${r.data.skipped}.`
            : 'SPF, DKIM and DMARC are checked in the first report of an app that has a domain name.'
        }
      />
    )
  const rows = emailRows(r.data)
  return (
    <Card>
      <CardHeader>
        <CardTitle>{r.data.domain}</CardTitle>
        <span className="text-xs text-muted">
          Checked <Ago iso={r.at} />
        </span>
      </CardHeader>
      <CardBody className="space-y-4">
        {r.data.verdict_text && (
          <p className="flex items-center gap-2 text-base font-medium">
            <SeverityDot severity={r.data.verdict === 'cannot' ? 'ok' : 'critical'} />
            {r.data.verdict_text}
          </p>
        )}
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-muted">
            <tr>
              <th className="w-24 pb-2 font-medium">Record</th>
              <th className="w-32 pb-2 font-medium">Status</th>
              <th className="pb-2 font-medium">What we found</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.name} className="border-t border-line align-top">
                <td className="py-2 font-medium">{row.name}</td>
                <td className="py-2">
                  <span className="inline-flex items-center gap-1.5">
                    <SeverityDot severity={!row.found ? row.missing : row.weak ? 'medium' : 'ok'} />
                    {!row.found ? 'Missing' : row.weak ? 'Found, weak' : 'Found'}
                  </span>
                </td>
                <td className="py-2 font-mono text-xs break-all">{row.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </CardBody>
    </Card>
  )
}
