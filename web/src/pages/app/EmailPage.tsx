// EmailPage (/apps/:id/email): Email and domain, like the report's tab. Spoofing protection (SPF,
// DKIM, DMARC, MX and the email issues), the DMARC reports (DmarcSection), then the domain: when
// its registration expires (from the tls check), registered look-alike domains (from the lookalike
// check) and the open domain issues. The search box filters the issue lists by title or location.
// A repo-only app (no website) gets NoWebsite instead.
// Uses: NoWebsite, hooks.useAppResults, hooks.useIssues, EmailSection, DmarcSection, UptimePage
// (DaysLeft), ScoreTile, IssueList, IssueSearch, QueryError, lib/results. Used by: src/App.tsx.
import { useState } from 'react'
import { useAppResults, useIssues } from '@/api/hooks'
import type { Finding } from '@/api/types'
import { IssueList } from '@/components/IssueList'
import { IssueSearch, matchesSearch } from '@/components/IssueSearch'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { ScoreTile } from '@/components/ScoreTile'
import { CardSkeleton } from '@/components/skeletons'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { type LookalikeData, type TlsData, resultOf } from '@/lib/results'
import { useHashScroll } from '@/lib/useHashScroll'
import { ago } from '@/lib/utils'
import { useAppContext } from './AppLayout'
import { DmarcSection } from './DmarcSection'
import { EmailSection } from './EmailSection'
import { DaysLeft } from './UptimePage'
import { NoWebsite } from './NoWebsite'

type Result<T> = ReturnType<typeof resultOf<T>>

function LookalikeTile({ result }: { result: Result<LookalikeData> }) {
  if (!result)
    return (
      <ScoreTile
        label="Look-alike domains"
        value="Not checked"
        severity={null}
        hint="Pick Lookalike domains in New report"
      />
    )
  const d = result.data
  const n = d.lookalikes ?? 0
  const of = d.total ? `${d.checked ?? 0} of ${d.total} variants` : 'variants'
  return (
    <ScoreTile
      label="Look-alike domains"
      value={n === 0 ? 'None found' : `${n} registered`}
      severity={n === 0 ? 'ok' : 'medium'}
      hint={`Checked ${of}${d.partial ? ' (partial)' : ''}, ${ago(result.at)}`}
    />
  )
}

/** The registered look-alikes the open finding lists (mail-capable ones first, at most 30). */
function LookalikeList({ finding }: { finding: Finding }) {
  const ev = finding.evidence as { domains?: unknown; with_mail?: unknown; count?: unknown }
  const domains = Array.isArray(ev.domains) ? ev.domains.map(String) : []
  if (domains.length === 0) return null
  const count = typeof ev.count === 'number' ? ev.count : domains.length
  const mail = typeof ev.with_mail === 'number' ? ev.with_mail : 0
  return (
    <Card>
      <CardHeader>
        <CardTitle>Registered look-alikes</CardTitle>
        <span className="text-xs text-muted">
          {mail > 0 ? `${mail} can receive email · ` : ''}
          {count > domains.length ? `showing ${domains.length} of ${count}` : `${count} in all`}
        </span>
      </CardHeader>
      <ul className="grid grid-cols-3 gap-x-6 gap-y-1.5 px-5 py-4 font-mono text-xs">
        {domains.map((d) => (
          <li key={d} className="truncate" title={d}>
            {d}
          </li>
        ))}
      </ul>
    </Card>
  )
}

export default function EmailPage() {
  const app = useAppContext()
  if (!app.url) return <NoWebsite app={app} title="Email and domain" />
  return <EmailPageContent />
}

function EmailPageContent() {
  const app = useAppContext()
  const results = useAppResults(app.id)
  const domainIssues = useIssues({ app_id: app.id, check: ['domain.', 'lookalike.', 'dns.'] })
  const tls = resultOf<TlsData>(results.data, 'tls')
  const look = resultOf<LookalikeData>(results.data, 'lookalike')
  const dom = tls?.data.domain
  const registered = domainIssues.data?.items.find((f) => f.check_id === 'lookalike.registered')
  useHashScroll(!results.isLoading)
  const [search, setSearch] = useState('')

  return (
    <div className="max-w-5xl space-y-8">
      <PageHeader title="Email and domain" subtitle={app.host} />

      <IssueSearch value={search} onChange={setSearch} />
      <QueryError query={results} what="the email and domain checks" />
      <EmailSection
        appId={app.id}
        results={results.data}
        loading={results.isLoading}
        search={search}
      />
      <DmarcSection appId={app.id} search={search} />

      <section id="domain" aria-labelledby="domain-h" className="scroll-mt-6 space-y-3">
        <h2 id="domain-h" className="text-heading">
          Domain
        </h2>
        {results.isLoading ? (
          <CardSkeleton lines={3} />
        ) : (
          <div className="grid grid-cols-2 gap-4">
            {dom?.ok ? (
              <DaysLeft label="Domain expires in" iso={dom.expires} />
            ) : (
              <ScoreTile
                label="Domain expiry"
                value={tls ? 'Not available' : 'Not checked'}
                severity={null}
                meter={null}
                hint={dom?.error ?? (tls ? undefined : 'Checked with the certificate')}
              />
            )}
            <LookalikeTile result={look} />
          </div>
        )}
        {registered && <LookalikeList finding={registered} />}
        <IssueList
          items={domainIssues.data?.items.filter((i) => matchesSearch(i, search))}
          loading={domainIssues.isLoading}
          query={domainIssues}
          searched={search}
          emptyText="No open domain issues."
        />
      </section>
    </div>
  )
}
