// The report's OWASP Top 10 row, in the Security tab head: a small label, then one chip per
// category with open issues (its ID, name and count), each opening the Issues page filtered to
// that app and category. Nothing when no open issue has a category.
// Uses: react-router, lib/issueCodes, src/api/report. Used by: report/GroupPanel.
import { Link } from 'react-router'
import type { OwaspCount } from '@/api/report'
import { OWASP_EDITION } from '@/lib/issueCodes'

/** The Issues page for one app's open issues in one OWASP category. */
export function owaspIssuesHref(appId: number, id: string): string {
  return `/issues?${new URLSearchParams({ app: String(appId), owasp: id, from: 'app' })}`
}

export function OwaspLine({
  title,
  categories,
  appId,
}: {
  title: string
  categories: OwaspCount[]
  appId: number
}) {
  if (!categories.length) return null
  return (
    <div className="mt-3" data-owasp-line>
      <div className="mb-1.5 text-xs font-medium tracking-wider text-muted uppercase">{title}</div>
      <ul className="flex flex-wrap gap-1.5">
        {categories.map((c) => (
          <li key={c.id}>
            <Link
              to={owaspIssuesHref(appId, c.id)}
              className="inline-flex items-center gap-2 rounded-md border border-line bg-raised py-1 pr-1 pl-2 text-[0.8125rem] text-fg no-underline hover:border-muted"
              title={`${c.id}:${OWASP_EDITION} ${c.name}: ${c.count} open ${c.count === 1 ? 'issue' : 'issues'}`}
            >
              <span className="font-mono text-xs text-muted">{c.id}</span>
              {c.name}
              <span className="min-w-6 rounded bg-card px-1.5 text-center font-mono text-xs font-semibold">
                {c.count}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  )
}
