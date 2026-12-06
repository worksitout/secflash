// AppTimeline: the "What happened, and when" card of the app Overview. The range (Last 7 / 30 / 90
// days), then Deploys | Issues | Changes: one kind of event at a time on the chart of the app's
// score (TimelineChart), and one plain sentence under it worked out from the data (timelineWords).
// Picking a deploy lists what happened in its next 24 hours under the chart; picking a day of
// issues or changes lists them; one change opens the Changes page. A range with nothing in it says
// so in one sentence instead of an empty chart.
// Uses: api/hooks-timeline, TimelineChart, TimelineDetail, timelineWords, QueryError, ui (card,
// chip-tabs, skeleton). Used by: OverviewPage.
import { useState } from 'react'
import { type Timeline, type TimelineDays, useTimeline } from '@/api/hooks-timeline'
import { QueryError } from '@/components/QueryError'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { ChipTabs, TimeRangeTabs } from '@/components/ui/chip-tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { TimelineChart } from './TimelineChart'
import { type Picked, TimelineDetail } from './TimelineDetail'
import { type EventKind, summary } from './timelineWords'

const PERIODS = [7, 30, 90] as const
const KINDS: { value: EventKind; label: string }[] = [
  { value: 'deploys', label: 'Deploys' },
  { value: 'issues', label: 'Issues' },
  { value: 'changes', label: 'Changes' },
]

/** Nothing at all to draw: no report, deploy, change or issue in the range. */
const isBlank = (t: Timeline) =>
  t.scores.length + t.deploys.length + t.changes.length + t.issues.length === 0

export function AppTimeline({ appId }: { appId: number }) {
  const [days, setDays] = useState<TimelineDays>(30)
  const [kind, setKind] = useState<EventKind>('deploys')
  const [picked, setPicked] = useState<Picked | null>(null)
  const query = useTimeline(appId, days)
  const t = query.data
  return (
    <section aria-label="Timeline">
      <Card>
        <CardHeader>
          <CardTitle>What happened, and when</CardTitle>
          <TimeRangeTabs
            ranges={PERIODS}
            value={days}
            onChange={(d) => {
              setPicked(null)
              setDays(d)
            }}
          />
        </CardHeader>
        {query.isError && !t ? (
          <QueryError query={query} what="the timeline" bare />
        ) : !t ? (
          <CardBody aria-busy="true" aria-label="Loading" className="space-y-3">
            <Skeleton className="h-40 w-full" />
            <Skeleton className="h-4 w-1/3" />
          </CardBody>
        ) : isBlank(t) ? (
          <CardBody>
            <p className="max-w-[70ch] text-body text-muted">
              Nothing in the last {t.days} days. Each report adds its score here; deploys, issues
              and changes on the live site appear on the day they happened.
              {!t.changes_checked && ' Changes on the live site are not checked for this app.'}
            </p>
          </CardBody>
        ) : (
          <>
            <CardBody>
              <ChipTabs
                label="Events shown"
                tabs={KINDS}
                value={kind}
                onChange={(k) => {
                  setPicked(null)
                  setKind(k as EventKind)
                }}
                className="mb-3"
              />
              <TimelineChart t={t} kind={kind} appId={appId} picked={picked} onPick={setPicked} />
              <p className="mt-3 text-body">{summary(t, kind)}</p>
            </CardBody>
            {picked && <TimelineDetail picked={picked} timeline={t} appId={appId} />}
          </>
        )}
      </Card>
    </section>
  )
}
