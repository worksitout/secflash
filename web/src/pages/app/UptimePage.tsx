// UptimePage (/apps/:id/uptime): current status from Gatus and uptime 24h/7d/30d in one strip, a
// 30-day strip of daily bars, and the SSL certificate and domain expiry from the latest tls result
// (#certificate).
// A repo-only app (no website) gets NoWebsite instead.
// Uses: NoWebsite, Ago, hooks (useUptime, useAppResults, useIssues), StatStrip, UptimeDaysCard, IssueList,
// EmptyState, QueryError, lib/useHashScroll. Used by: src/App.tsx; DaysLeft also by EmailPage.
import { Activity } from 'lucide-react'
import { useIssues, useAppResults, useUptime } from '@/api/hooks'
import type { UptimeData } from '@/api/types'
import { EmptyState } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { daysFraction, ScoreTile } from '@/components/ScoreTile'
import { CardSkeleton, StripSkeleton } from '@/components/skeletons'

import { StatCell, StatStrip } from '@/components/StatStrip'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { UptimeDaysCard } from '@/components/UptimeDaysCard'
import { Ago } from '@/components/Ago'
import { daysUntil, resultOf, type TlsData } from '@/lib/results'
import { formatUptime } from '@/lib/uptime'
import { useHashScroll } from '@/lib/useHashScroll'
import { ago, dateOnly, dateTime } from '@/lib/utils'
import { useAppContext } from './AppLayout'
import { NoWebsite } from './NoWebsite'

const PERIODS = [
  ['24h', 'Last 24 hours'],
  ['7d', 'Last 7 days'],
  ['30d', 'Last 30 days'],
] as const

function upSeverity(fraction: number | null | undefined) {
  if (fraction === null || fraction === undefined) return null
  if (fraction >= 0.999) return 'ok'
  return fraction >= 0.99 ? 'medium' : 'critical'
}

export function UptimeStatus({ up }: { up: UptimeData }) {
  if (!up.available)
    return (
      <EmptyState
        tone="error"
        icon={Activity}
        title="Uptime monitoring is not running"
        text={`SecFlash could not reach its Gatus service, so there is no uptime data. ${up.error ?? ''}`.trim()}
      />
    )
  if (!up.known)
    return (
      <EmptyState
        icon={Activity}
        title="Not monitored yet"
        text="Gatus starts checking after the app is approved and its config is regenerated."
      />
    )
  return (
    <div className="space-y-4">
      <StatStrip>
        <StatCell
          label="Status now"
          value={up.healthy ? 'Up' : 'Down'}
          unit={`Checked ${ago(up.last_check)}`}
          severity={up.healthy ? 'ok' : 'critical'}
        />
        {PERIODS.map(([key, label]) => {
          const uptime = up.uptime?.[key]
          return (
            <StatCell
              key={key}
              label={label}
              value={uptime === null || uptime === undefined ? null : formatUptime(uptime)}
              severity={upSeverity(uptime)}
            />
          )
        })}
      </StatStrip>
      <UptimeDaysCard up={up} />
    </div>
  )
}

export function DaysLeft({ label, iso }: { label: string; iso: string | undefined }) {
  const days = daysUntil(iso)
  if (days === null)
    return <ScoreTile label={label} value="No data yet" severity={null} meter={null} />
  const severity = days < 7 ? 'critical' : days < 30 ? 'medium' : 'ok'
  return (
    <ScoreTile
      label={label}
      value={days < 0 ? 'Expired' : `${days} days`}
      severity={severity}
      meter={daysFraction(days)}
      hint={iso ? `Valid until ${dateOnly(iso)}` : undefined}
    />
  )
}

export function SslCard({ tls }: { tls: ReturnType<typeof resultOf<TlsData>> }) {
  if (!tls || (!tls.data.certificate && !tls.data.domain))
    return (
      <EmptyState
        icon={Activity}
        title="No certificate data yet"
        text="The certificate and domain expiry show here after the first report. Plain http apps have no certificate."
      />
    )
  const cert = tls.data.certificate
  const dom = tls.data.domain
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        {cert?.ok ? (
          <DaysLeft label="Certificate expires in" iso={cert.not_after} />
        ) : (
          <ScoreTile
            label="Certificate"
            value={cert && cert.ok === false ? 'Not valid' : 'Not checked'}
            severity={cert && cert.ok === false ? 'critical' : null}
            meter={null}
            hint={cert?.error}
          />
        )}
        {dom?.ok ? (
          <DaysLeft label="Domain expires in" iso={dom.expires} />
        ) : (
          <ScoreTile
            label="Domain expiry"
            value="Not available"
            severity={null}
            meter={null}
            hint={dom?.error}
          />
        )}
      </div>
      {cert?.ok && (
        <Card>
          <CardHeader>
            <CardTitle>Certificate details</CardTitle>
            <span className="text-xs text-muted">
              Checked <Ago iso={tls.at} />
            </span>
          </CardHeader>
          <CardBody>
            <dl className="grid grid-cols-[10rem_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-muted">Issuer</dt>
              <dd>{cert.issuer || 'unknown'}</dd>
              <dt className="text-muted">TLS version</dt>
              <dd className="font-mono text-[0.8125rem]">{cert.protocol ?? 'unknown'}</dd>
              <dt className="text-muted">Valid until</dt>
              <dd>{cert.not_after ? dateTime(cert.not_after) : 'unknown'}</dd>
              {dom?.ok && (
                <>
                  <dt className="text-muted">Domain</dt>
                  <dd className="font-mono text-[0.8125rem]">{dom.domain}</dd>
                  <dt className="text-muted">Domain valid until</dt>
                  <dd>{dom.expires ? dateOnly(dom.expires) : 'unknown'}</dd>
                </>
              )}
            </dl>
          </CardBody>
        </Card>
      )}
    </div>
  )
}

export default function UptimePage() {
  const app = useAppContext()
  if (!app.url) return <NoWebsite app={app} title="Uptime and SSL" />
  return <UptimePageContent />
}

function UptimePageContent() {
  const app = useAppContext()
  const uptime = useUptime(app.id)
  const results = useAppResults(app.id)
  const issues = useIssues({ app_id: app.id, category: ['uptime'] })
  const tls = resultOf<TlsData>(results.data, 'tls')
  useHashScroll(!results.isLoading)

  return (
    <div className="max-w-5xl space-y-6">
      <PageHeader title="Uptime and SSL" subtitle={app.host} />

      <section className="space-y-3">
        <h2 className="text-heading">Uptime</h2>
        {uptime.isLoading && <StripSkeleton count={4} />}
        {uptime.data && <UptimeStatus up={uptime.data} />}
        <QueryError query={uptime} what="uptime" />
      </section>

      <section id="certificate" className="scroll-mt-6 space-y-3">
        <h2 className="text-heading">Certificate and domain</h2>
        {results.isLoading ? (
          <CardSkeleton lines={4} />
        ) : results.isError && !results.data ? (
          <QueryError query={results} what="the certificate check" />
        ) : (
          <SslCard tls={tls} />
        )}
      </section>

      <section className="space-y-3">
        <h2 className="text-heading">Open issues</h2>
        <IssueList
          items={issues.data?.items}
          loading={issues.isLoading}
          query={issues}
          emptyText="No open uptime or certificate issues."
        />
      </section>
    </div>
  )
}
