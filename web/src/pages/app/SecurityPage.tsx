// SecurityPage (/apps/:id/security): the app's Security group, in the report's subgroups, each a
// section with its open counts and a sticky jump list on top: Headers and TLS (with the headers
// last seen), Firewall and hosting (exposed files and the site content watch's issues and last
// look too), Attack tests (ZAP, API testing), Privacy
// and scripts (was its own page) and Code (was its own page). One search box filters every
// section's issues by title or location. Look-alike domains live on Email and domain. Old
// /privacy-scripts, /privacy, /scripts and /code links land on their section (App.tsx).
// Uses: Ago, AppAddress (appLabel), hooks (useIssues, useAppResults), IssueList, IssueSearch, NewScanButton, EmptyState,
// QueryError, lib/results, lib/useHashScroll, securitySections, SecurityParts, PrivacySection,
// CodeSection. Used by: src/App.tsx routes.
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useAppResults, useIssues } from '@/api/hooks'
import type { Finding } from '@/api/types'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import { IssueSearch, matchesSearch } from '@/components/IssueSearch'
import { NewScanButton } from '@/components/NewScanDialog'
import { appLabel } from '@/components/AppAddress'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import {
  type CodeScanData,
  type JsChecksData,
  type PageVisitData,
  resultOf,
  type SiteWatchData,
} from '@/lib/results'
import { useHashScroll } from '@/lib/useHashScroll'
import { useAppContext } from './AppLayout'
import { CodeSection, hasCode } from './CodeSection'
import { mergeIssues, PrivacySection } from './PrivacySection'
import {
  HeadersCard,
  JumpList,
  pagesOf,
  SecuritySection,
  SiteWatchNote,
  SubHeading,
} from './SecurityParts'
import { SECURITY_SECTIONS, type SectionId, sectionOf, shownElsewhere } from './securitySections'

type Buckets = Record<SectionId, Finding[]>

/** The page's issues per section; a section is missing while its lists load. Without a repo or
 * an uploaded file the Code section holds nothing (it says how to connect one). */
function bucket(
  security: Finding[] | undefined,
  privacy: Finding[] | undefined,
  code: Finding[] | undefined,
  hasCode: boolean,
): Partial<Buckets> {
  const out: Partial<Buckets> = {}
  if (security) {
    const mine = security.filter((f) => !shownElsewhere(f))
    for (const id of ['headers-tls', 'firewall', 'attack-tests'] as const)
      out[id] = mine.filter((f) => sectionOf(f) === id)
    const here = (id: SectionId) => mine.filter((f) => sectionOf(f) === id)
    out['privacy-scripts'] = mergeIssues(privacy, here('privacy-scripts'))
    out.code = hasCode ? mergeIssues(code, here('code')) : []
  }
  return out
}

export default function SecurityPage() {
  const app = useAppContext()
  const security = useIssues({ app_id: app.id, category: ['security'] })
  const privacyCat = useIssues({ app_id: app.id, category: ['privacy'] })
  const fromVisit = useIssues({ app_id: app.id, source: ['page_visit', 'js_checks'] })
  const codeCat = useIssues({ app_id: app.id, category: ['code', 'store'] })
  const results = useAppResults(app.id)
  const [search, setSearch] = useState('')

  const headers = results.data?.find((r) => r.source === 'headers')
  const exposed = results.data?.find((r) => r.source === 'exposed')
  const waf = results.data?.find((r) => r.source === 'waf_present')
  const siteWatch = results.data?.find((r) => r.source === 'site_watch')
  const visit = resultOf<PageVisitData>(results.data, 'page_visit')
  const js = resultOf<JsChecksData>(results.data, 'js_checks')
  const codeScan = resultOf<CodeScanData>(results.data, 'code_scan')
  const pages = pagesOf(headers?.data)

  const all = useMemo(
    () =>
      bucket(
        security.data?.items,
        mergeIssues(privacyCat.data?.items, fromVisit.data?.items),
        codeCat.data?.items,
        hasCode(app),
      ),
    [security.data, privacyCat.data, fromVisit.data, codeCat.data, app],
  )
  const shown = Object.fromEntries(
    Object.entries(all).map(([k, v]) => [k, v?.filter((f) => matchesSearch(f, search))]),
  ) as Partial<Buckets>
  const ids = SECURITY_SECTIONS.map(([id]) => id)
  const ready = ids.every((id) => all[id] !== undefined)
  const sum = (b: Partial<Buckets>) =>
    ready ? ids.reduce((n, id) => n + (b[id]?.length ?? 0), 0) : undefined
  useHashScroll(ready && !results.isLoading)

  const loading = security.isLoading
  const privacyLoading = loading || privacyCat.isLoading || fromVisit.isLoading
  const visitIssues = [security, privacyCat, fromVisit]

  return (
    <div className="max-w-5xl">
      <PageHeader
        title="Security"
        subtitle={appLabel(app)}
        actions={<NewScanButton appId={app.id} disabled={app.status !== 'active'} />}
      />
      <JumpList
        sections={SECURITY_SECTIONS.map(([id, , label]) => ({
          id,
          label,
          open: shown[id]?.length,
        }))}
      />
      <div className="space-y-10 pt-5 pb-16">
        <IssueSearch value={search} onChange={setSearch} shown={sum(shown)} total={sum(all)} />

        <SecuritySection
          id="headers-tls"
          title="Headers and TLS"
          range="SF-SEC-100–299"
          items={shown['headers-tls']}
        >
          <IssueList
            items={shown['headers-tls']}
            loading={loading}
            query={security}
            searched={search}
            compact
            emptyText="No open header or encryption issues."
          />
          <SubHeading id="headers-seen">Headers seen</SubHeading>
          {results.isLoading && <CardSkeleton lines={5} />}
          <QueryError query={results} what="the headers" />
          {results.data && pages.length === 0 && (
            <StateNote tone="neutral">
              Headers show here after the first scan has fetched your key pages.
            </StateNote>
          )}
          {headers && pages.length > 0 && (
            <p className="text-xs text-muted">
              From the scan <Ago iso={headers.at} />.
            </p>
          )}
          {pages.map((p) => (
            <HeadersCard key={p.url} page={p} />
          ))}
        </SecuritySection>

        <SecuritySection
          id="firewall"
          title="Firewall and hosting"
          range="SF-SEC-300–399"
          items={shown.firewall}
        >
          <IssueList
            items={shown.firewall}
            loading={loading}
            query={security}
            searched={search}
            compact
            emptyText="No firewall, hosting or exposed-file issues."
          />
          {exposed ? (
            <p className="text-xs text-muted">
              Exposed files: own list of risky paths
              {exposed.data.nuclei === 'ran' ? ' and Nuclei' : ''}, checked <Ago iso={exposed.at} />
              .
              {waf && (
                <>
                  {' '}
                  Web firewall checked <Ago iso={waf.at} />.
                </>
              )}
            </p>
          ) : (
            results.data && (
              <p className="text-xs text-muted">
                Files like .env, backups and admin panels are looked for in the first scan.
              </p>
            )
          )}
          {siteWatch && (
            <SiteWatchNote at={siteWatch.at} data={siteWatch.data as SiteWatchData} />
          )}
        </SecuritySection>

        <SecuritySection
          id="attack-tests"
          title="Attack tests"
          range="SF-SEC-600–699"
          items={shown['attack-tests']}
        >
          <IssueList
            items={shown['attack-tests']}
            loading={loading}
            query={security}
            searched={search}
            compact
            emptyText="No open attack-test issues. ZAP's deep scan and API testing run when you pick them in New report."
          />
        </SecuritySection>

        <PrivacySection
          items={shown['privacy-scripts']}
          loading={privacyLoading}
          query={visitIssues}
          search={search}
          visit={visit}
          js={js}
          resultsLoaded={!!results.data}
          appId={app.id}
        />

        <CodeSection
          app={app}
          items={shown.code}
          loading={loading || codeCat.isLoading}
          query={[security, codeCat]}
          search={search}
          sbom={codeScan?.data.sbom}
          notes={results.data?.find((r) => r.source === 'code_scan')?.notes}
        />

        <p className="text-xs text-muted">
          Email and look-alike domains are on{' '}
          <Link to={`/apps/${app.id}/email`}>Email and domain</Link>; what your public files give
          away is on <Link to={`/apps/${app.id}/exposure`}>Exposure</Link>.
        </p>
      </div>
    </div>
  )
}
