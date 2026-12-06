// ThreatAdvisories: the advisories about one package, inside its row's panel: worst first, a page
// at a time from the API, with "Showing x of y" and Load more (the same footer the Threats list
// uses). Each line: severity, the advisory's id (a link to it), its first sentence when that fits
// whole, the version that fixes it, and its marks.
// Uses: hooks-threats (usePackageAdvisories), QueryError, skeletons, ui/button, ThreatTags,
// ThreatsFooter, src/api/types. Used by: ThreatPackageRow.
import { usePackageAdvisories } from '@/api/hooks-threats'
import type { ThreatAdvisory } from '@/api/types'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { ThreatsFooter } from './ThreatsFooter'
import { SeverityTag, ThreatTags } from './ThreatTags'

function Advisory({ a }: { a: ThreatAdvisory }) {
  return (
    <li className="flex items-start gap-3 py-2.5">
      <SeverityTag severity={a.severity} className="shrink-0" />
      <div className="min-w-0 flex-1 text-sm">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
          <a href={a.link} target="_blank" rel="noreferrer" className="font-mono text-[0.8125rem]">
            {a.ref}
          </a>
          {a.fixed_version ? (
            <span className="text-muted">
              Fixed in <span className="font-mono text-[0.8125rem]">{a.fixed_version}</span>
            </span>
          ) : null}
        </div>
        {a.summary && <p className="mt-0.5 text-muted">{a.summary}</p>}
      </div>
      <ThreatTags
        exploited={a.exploited}
        epss={a.epss_percent}
        noFix={a.no_fix}
        mayAffect={a.state === 'may_affect'}
      />
    </li>
  )
}

export function ThreatAdvisories({ ecosystem, name }: { ecosystem: string; name: string }) {
  const query = usePackageAdvisories(ecosystem, name, true)
  const pages = query.data?.pages ?? []
  const items = pages.flatMap((p) => p.items)
  const total = pages[0]?.total ?? 0
  if (query.isLoading) return <ListSkeleton rows={2} />
  if (!query.data) return <QueryError query={query} what="the advisories" />
  return (
    <div>
      <ul aria-label={`Advisories about ${name}`} className="divide-y divide-line">
        {items.map((a) => (
          <Advisory key={a.id} a={a} />
        ))}
      </ul>
      <ThreatsFooter
        shown={items.length}
        total={total}
        what="advisories"
        more={query.hasNextPage ? () => query.fetchNextPage() : undefined}
        loading={query.isFetchingNextPage}
      />
    </div>
  )
}
