// The Privacy and scripts section of the Security page (it was its own page; /privacy-scripts and
// the older /privacy and /scripts land here): what the app loads from other companies and what it
// gives them, from the latest logged-out page visit. Its open privacy, script, cookie and key
// issues, then the third parties and where data goes, scripts by company, cookies and storage.
// mergeIssues joins the issue lists behind it.
// A link opens the visitor data map (Inventory → Third parties).
// Uses: react-router, Ago, IssueList, EmptyState (StateNote), lib/results, privacyData, PrivacyTables,
// SecurityParts. Used by: SecurityPage.
import { EyeOff } from 'lucide-react'
import { Link } from 'react-router'
import type { Finding } from '@/api/types'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import type { FailedQuery } from '@/components/QueryError'
import type { JsChecksData, PageVisitData, Result } from '@/lib/results'
import { byIssueOrder } from '@/lib/confidence'
import { ago } from '@/lib/utils'
import { groupByCompany, mergeFlows, storageOf, uniqueCookies } from './privacyData'
import { CookiesCard, DataFlowCard, ScriptsCard, StorageCard } from './PrivacyTables'
import { SecuritySection, SubHeading } from './SecurityParts'

/** Issue lists as one, without repeats, most severe first and most confident within a severity
 * (equal ones keep the API's order); undefined while any of them is still loading. */
export function mergeIssues(...lists: (Finding[] | undefined)[]): Finding[] | undefined {
  if (lists.some((l) => l === undefined)) return undefined
  const byId = new Map<number, Finding>()
  for (const l of lists) for (const f of l ?? []) byId.set(f.id, f)
  return [...byId.values()].sort(byIssueOrder)
}

export function PrivacySection({
  items,
  loading,
  query,
  search,
  visit,
  js,
  resultsLoaded,
  appId,
}: {
  appId: number
  /** Its open issues after the search. */
  items: Finding[] | undefined
  loading: boolean
  query: FailedQuery[]
  search: string
  visit: Result<PageVisitData> | undefined
  js: Result<JsChecksData> | undefined
  resultsLoaded: boolean
}) {
  const pages = visit?.data.pages?.length ?? 0
  return (
    <SecuritySection
      id="privacy-scripts"
      title="Privacy and scripts"
      range="SF-SEC-400–599"
      items={items}
    >
      <p className="text-sm text-muted">
        What the app loads from other companies and where data goes.
        {visit && ` Visited ${pages} page${pages === 1 ? '' : 's'} logged out, ${ago(visit.at)}.`}
      </p>
      <IssueList
        items={items}
        searched={search}
        loading={loading}
        query={query}
        compact
        emptyText="No open privacy, script, cookie or key issues."
      />
      {js && (
        <p className="text-xs text-muted">
          {js.data.files_scanned ?? 0} JavaScript file{js.data.files_scanned === 1 ? '' : 's'}{' '}
          checked for leaked keys and outdated libraries <Ago iso={js.at} />.
        </p>
      )}
      {resultsLoaded && !visit && (
        <StateNote tone="neutral" icon={EyeOff}>
          No page visit yet. Run a report with the Page visit check to see who your pages talk to,
          which scripts load and what they keep in the browser.
        </StateNote>
      )}
      {visit && (
        <>
          <SubHeading id="data-flow">Third parties and where data goes</SubHeading>
          <p className="text-sm">
            <Link to={`/apps/${appId}/inventory?tab=third-parties&view=map`}>Visitor data map</Link>
          </p>
          <DataFlowCard flows={mergeFlows(visit.data)} />
          <SubHeading id="scripts">Scripts by company</SubHeading>
          <ScriptsCard companies={groupByCompany(visit.data)} />
          <SubHeading id="cookies">Cookies and storage</SubHeading>
          <CookiesCard cookies={uniqueCookies(visit.data)} />
          <StorageCard storage={storageOf(visit.data)} />
        </>
      )}
    </SecuritySection>
  )
}
