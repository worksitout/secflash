// The tables of the Security page's Privacy and scripts section, each a flat card: where data goes (third parties,
// owner, server country, EU or not, the server's network when no list knows the owner),
// third-party scripts by company, cookies with their flags and what each is for, and
// browser storage (key names and the kind of data, never values).
// Uses: privacyData, lib/results, lib/vitals, SeverityDot, EmptyState, ui/card.
// Used by: PrivacySection (on the Security page).
import { CircleCheck } from 'lucide-react'
import { EmptyState } from '@/components/EmptyState'
import { SeverityDot } from '@/components/SeverityBadge'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import type { DataFlow, PageCookie, StoredItem } from '@/lib/results'
import { cn } from '@/lib/utils'
import { formatBytes } from '@/lib/vitals'
import { type CompanyGroup, KIND_LABEL, countryName } from './privacyData'

const TH = 'px-3 py-2 font-medium'
const ROW = 'border-b border-line last:border-b-0'

function EuMark({ inEu }: { inEu: boolean | null }) {
  if (inEu === null) return <span className="text-muted">Unknown</span>
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        aria-hidden
        className={cn('inline-block size-2 rounded-full', inEu ? 'bg-ok' : 'bg-medium')}
      />
      {inEu ? 'Yes' : 'No'}
    </span>
  )
}

function Flag({ on, bad }: { on: boolean; bad: 'medium' | 'info' }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <SeverityDot severity={on ? 'ok' : bad} />
      {on ? 'Yes' : 'No'}
    </span>
  )
}

export function DataFlowCard({ flows }: { flows: DataFlow[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Third parties</CardTitle>
        <span className="text-xs text-muted">
          {flows.length} third part{flows.length === 1 ? 'y' : 'ies'}
        </span>
      </CardHeader>
      <CardBody className="p-0">
        {flows.length === 0 ? (
          <p className="px-5 py-4 text-sm text-muted">
            The visited pages only talk to your own domain.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-muted">
              <tr className="border-b border-line">
                <th className={`${TH} pl-5`}>Company</th>
                <th className={TH}>Address</th>
                <th className={TH}>Server in</th>
                <th className={TH}>EU</th>
                <th className={`${TH} pr-5 text-right`}>Requests</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((f) => (
                <tr key={f.host} className={ROW}>
                  <td className="px-5 py-2">
                    {f.company || f.owner || <span className="text-muted">Unknown</span>}
                    {f.category && <span className="ml-2 text-xs text-muted">{f.category}</span>}
                    {!f.company && !f.owner && f.network && (
                      <span className="ml-2 text-xs text-muted">on {f.network}&apos;s network</span>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{f.host}</td>
                  <td className="px-3 py-2">{countryName(f.country)}</td>
                  <td className="px-3 py-2">
                    <EuMark inEu={f.in_eu} />
                  </td>
                  <td className="px-5 py-2 text-right font-mono">{f.requests}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="border-t border-line px-5 py-3 text-xs text-muted">
          A server&apos;s country isn&apos;t the company&apos;s home: a US company with an EU server
          is still a US company, so check both. IP Geolocation by{' '}
          <a href="https://db-ip.com" target="_blank" rel="noreferrer noopener">
            DB-IP
          </a>
          .
        </p>
      </CardBody>
    </Card>
  )
}

export function ScriptsCard({ companies }: { companies: CompanyGroup[] }) {
  if (companies.length === 0)
    return (
      <EmptyState
        tone="good"
        icon={CircleCheck}
        title="No third-party scripts"
        text="Every script on the visited pages comes from your own domain."
      />
    )
  return (
    <Card>
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-muted">
          <tr className="border-b border-line">
            <th className={`${TH} pt-3 pl-5`}>Company</th>
            <th className={`${TH} pt-3`}>Type</th>
            <th className={`${TH} pt-3 text-right`}>Scripts</th>
            <th className={`${TH} pt-3 text-right`}>Size</th>
            <th className={`${TH} pt-3 pr-5`}>Hosts</th>
          </tr>
        </thead>
        <tbody>
          {companies.map((g) => (
            <tr key={g.company} className={`${ROW} align-top`}>
              <td className="py-2.5 pr-3 pl-5 font-medium">{g.company}</td>
              <td className="px-3 py-2.5 text-muted capitalize">
                {g.category.replace(/-/g, ' ') || 'unknown'}
              </td>
              <td className="px-3 py-2.5 text-right">{g.scripts}</td>
              <td className="px-3 py-2.5 text-right whitespace-nowrap">{formatBytes(g.bytes)}</td>
              <td className="py-2.5 pr-5 pl-3 font-mono text-xs break-all text-muted">
                {g.hosts.join(', ')}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

export function CookiesCard({ cookies }: { cookies: PageCookie[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Cookies</CardTitle>
        <span className="text-xs text-muted">
          {cookies.length} set on the first visit, before anyone logs in or accepts anything
        </span>
      </CardHeader>
      {cookies.length === 0 ? (
        <p className="px-5 py-4 text-sm text-muted">The visited pages set no cookies.</p>
      ) : (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-muted">
            <tr className="border-b border-line">
              <th className={`${TH} pl-5`}>Name</th>
              <th className={TH}>Domain</th>
              <th className={TH}>Party</th>
              <th className={TH}>Secure</th>
              <th className={TH}>HttpOnly</th>
              <th className={`${TH} pr-5`}>SameSite</th>
            </tr>
          </thead>
          <tbody>
            {cookies.map((c) => (
              <tr key={`${c.name}|${c.domain}|${c.path}`} className={ROW}>
                <td className="py-2 pr-3 pl-5 font-mono text-xs break-all">{c.name}</td>
                <td className="px-3 py-2 font-mono text-xs break-all text-muted">{c.domain}</td>
                <td className="px-3 py-2">
                  {c.third_party ? `Third party${c.owner ? ` (${c.owner})` : ''}` : 'First party'}
                  {c.product && (
                    <span className="ml-2 text-xs text-muted">
                      {c.product}, {c.used_for}
                    </span>
                  )}
                </td>
                <td className="px-3 py-2">
                  <Flag on={c.secure} bad="medium" />
                </td>
                <td className="px-3 py-2">
                  <Flag on={c.httpOnly} bad="info" />
                </td>
                <td className="py-2 pr-5 pl-3">{c.sameSite || 'Not set'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  )
}

export function StorageCard({ storage }: { storage: (StoredItem & { page: string })[] }) {
  const flagged = storage.filter((s) => s.kind !== 'other')
  return (
    <Card>
      <CardHeader>
        <CardTitle>Browser storage</CardTitle>
        <span className="text-xs text-muted">
          {storage.length} key{storage.length === 1 ? '' : 's'}, {flagged.length} worth a look
        </span>
      </CardHeader>
      <CardBody className="p-0">
        {storage.length === 0 ? (
          <p className="px-5 py-4 text-sm text-muted">
            Nothing is kept in localStorage or sessionStorage before anyone logs in.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-muted">
              <tr className="border-b border-line">
                <th className={`${TH} pl-5`}>Key</th>
                <th className={TH}>Where</th>
                <th className={TH}>Looks like</th>
                <th className={`${TH} pr-5`}>Page</th>
              </tr>
            </thead>
            <tbody>
              {storage.map((s) => (
                <tr key={`${s.page}-${s.area}-${s.key}`} className={ROW}>
                  <td className="px-5 py-2 font-mono text-xs">{s.key}</td>
                  <td className="px-3 py-2">
                    {s.area === 'local' ? 'localStorage' : 'sessionStorage'}
                  </td>
                  <td
                    className={cn('px-3 py-2', s.kind === 'other' ? 'text-muted' : 'font-medium')}
                  >
                    {KIND_LABEL[s.kind]}
                  </td>
                  <td className="truncate px-5 py-2 font-mono text-xs text-muted">{s.page}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="border-t border-line px-5 py-3 text-xs text-muted">
          Only key names and the kind of data are kept, never the values.
        </p>
      </CardBody>
    </Card>
  )
}
