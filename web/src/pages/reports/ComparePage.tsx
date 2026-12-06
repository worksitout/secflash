// ComparePage (/reports/:id/compare/:otherId): two finished reports of one app, before vs after
// (the older one is before, whatever the order in the address). Breadcrumb back to the report it
// was opened from, a head naming both reports (each links to itself) with Export (JSON, Markdown),
// then the sections in report/CompareParts: scores, issues, speed, not compared. A report that is
// missing, unfinished or of another app shows the API's reason with a way back.
// Uses: react-router, lucide-react, src/api/hooks-compare, report/CompareParts, report/util,
// ExportMenu, EmptyState, skeletons, ui/button.
// Used by: App.tsx.
import { GitCompare, SearchX } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { ApiError } from '@/api/client'
import { type CompareSide, useCompare } from '@/api/hooks-compare'
import { EmptyState } from '@/components/EmptyState'
import { ExportMenu } from '@/components/ExportMenu'
import { NotCompared, Issues, Scores, Speed } from '@/components/report/CompareParts'
import { longDate } from '@/components/report/util'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { StripCrumbs } from '@/components/TopStrip'

function Side({ label, s }: { label: string; s: CompareSide }) {
  return (
    <div className="min-w-0">
      <div className="text-xs font-semibold tracking-[0.06em] text-muted uppercase">{label}</div>
      <Link to={`/reports/${s.scan_id}`} className="text-[0.9375rem] font-semibold">
        Report #{s.scan_id}
      </Link>
      <div className="text-[0.8125rem] text-muted">
        {longDate(s.finished_at)} · {s.kind_label}
      </div>
    </div>
  )
}

export default function ComparePage() {
  const params = useParams()
  const id = Number(params.id)
  const other = Number(params.otherId)
  const q = useCompare(id, other)

  if (q.isLoading) return <CardSkeleton lines={8} />
  const c = q.data
  if (!c) {
    const why = q.error instanceof ApiError ? q.error.message : 'The comparison couldn’t be loaded.'
    return (
      <EmptyState
        icon={SearchX}
        title="Can’t compare these reports"
        text={why}
        action={
          <Button asChild variant="secondary">
            <Link to={Number.isFinite(id) && id > 0 ? `/reports/${id}` : '/reports'}>
              Back to the report
            </Link>
          </Button>
        }
      />
    )
  }
  const file = (format: string) => `/api/reports/${id}/compare/${other}/export?format=${format}`
  return (
    <article className="report mx-auto grid max-w-[1040px] gap-8 pb-24" data-compare>
      <div>
        <StripCrumbs
          items={[
            { label: c.app.name, to: `/apps/${c.app.id}/overview` },
            { label: 'Reports', to: `/apps/${c.app.id}/reports` },
            { label: `Report #${id}`, to: `/reports/${id}` },
            { label: `Compare with #${other}` },
          ]}
        />
        <header className="flex items-start gap-6">
          <div className="min-w-0">
            <h1 className="text-[1.75rem] leading-tight">Compare reports</h1>
            <div className="mt-4 flex items-start gap-8">
              <Side label="Before" s={c.before} />
              <GitCompare className="mt-5 size-4 shrink-0 text-muted" aria-hidden />
              <Side label="After" s={c.after} />
            </div>
          </div>
          <div className="ml-auto flex shrink-0 gap-2">
            <ExportMenu
              files={[
                { label: 'JSON', href: file('json') },
                { label: 'Markdown', href: file('markdown') },
              ]}
            />
          </div>
        </header>
      </div>
      <Scores c={c} />
      <Issues c={c} />
      <Speed c={c} />
      <NotCompared c={c} />
    </article>
  )
}
