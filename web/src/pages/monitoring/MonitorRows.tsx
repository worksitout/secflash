// MonitorRows: the row list of the Monitoring pages: the same single line as every issue (IssueLine:
// SF code, title, where it came from, severity), with New, Fixed, Came back or Changed beside the
// title. A click or Enter opens the panel (IssueSheet), which reads the issue behind the row and
// links to its page; a change to the app itself has no issue, so its panel shows the value before
// and now (ChangeValues); a pull request review shows what the change added (ReviewDetails) and
// links to the pull request. Every row names its source. An open issue offers the real Mark as expected on hover and
// keyboard focus; after a row goes, focus moves to the list, so a keyboard user isn't dropped at the
// top of the page. A page whose rows aren't issues (Detections) passes its own action and panel
// body as `parts`.
// Uses: lucide-react, react-router, hooks (useIssue), Ago, IssueLine, IssueSheet, MarkExpected,
// skeletons, ui/button, ui/card, ChangeValues, ReviewDetails.
// Used by: the Monitoring pages.
import { ArrowUpRight, Cloud, Globe, GitBranch, type LucideIcon, Rss, Server } from 'lucide-react'
import { type ReactNode, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useIssue } from '@/api/hooks'
import { Ago } from '@/components/Ago'
import { IssueLine, RowTag } from '@/components/IssueLine'
import { IssueDetails, IssueSheet } from '@/components/IssueSheet'
import { IssueExpectedAction, type OnGone } from '@/components/MarkExpected'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ChangeValues } from './ChangeValues'
import { ReviewDetails } from './ReviewDetails'
import type { MonitorRow, MonitorSource, SourceType } from './types'

const SOURCE_LOOK: Record<SourceType, { Icon: LucideIcon; word: string }> = {
  app: { Icon: Globe, word: 'App' },
  repo: { Icon: GitBranch, word: 'Repo' },
  server: { Icon: Server, word: 'Server' },
  cloud: { Icon: Cloud, word: 'Hosting' },
  feed: { Icon: Rss, word: 'Threat feed' },
}

export function SourceName({ source }: { source: MonitorSource }) {
  const { Icon, word } = SOURCE_LOOK[source.type]
  return (
    <span className="inline-flex items-center gap-1">
      <Icon className="size-3.5 shrink-0" aria-hidden />
      <span className="sr-only">{word}: </span>
      {source.name}
    </span>
  )
}

/** The panel's body: the issue behind the row, read once the panel opens. */
function IssueBody({ id, code }: { id: number; code?: string }) {
  const issue = useIssue(id)
  const it = issue.data
  if (issue.isLoading) return <ListSkeleton rows={3} />
  return (
    <IssueDetails
      code={code}
      summary={it?.summary}
      fix={it?.fix}
      evidence={
        it && {
          evidence: it.evidence,
          check_id: it.check_id,
          source: it.source,
          locations: [it.location],
          count: 1,
        }
      }
    />
  )
}

/** What a page puts in a row that has no issue behind it. */
export interface RowParts {
  /** Mark as expected or Bring back; `labelled` is the panel's button. */
  action: (row: MonitorRow, onGone: OnGone, labelled: boolean) => ReactNode
  body: (row: MonitorRow) => ReactNode
}

function Row({
  row,
  onGone,
  parts,
}: {
  row: MonitorRow
  onGone: () => void
  parts?: RowParts
}) {
  const [gone, setGone] = useState(false)
  const [open, setOpen] = useState(false)
  const button = useRef<HTMLButtonElement>(null)
  if (gone) return null
  // The panel stays shut when Undo or a refused mark brings the row back.
  const mark = (isGone: boolean) => {
    setGone(isGone)
    if (isGone) {
      setOpen(false)
      onGone()
    }
  }
  const canMark = row.findingId !== undefined && row.status
  const action = (labelled: boolean) =>
    parts
      ? parts.action(row, mark, labelled)
      : canMark && (
          <IssueExpectedAction
            labelled={labelled}
            ids={[row.findingId!]}
            status={row.status!}
            onGone={mark}
          />
        )
  const where = (
    <>
      <SourceName source={row.source} />
      {row.detail && (
        <>
          {' '}
          <span aria-hidden>·</span> <span>{row.detail}</span>
        </>
      )}
    </>
  )
  const whereNow = (
    // A long source gives way first, so the time is never the part that is cut off.
    <span className="flex max-w-full items-center gap-1 font-sans">
      <span className="min-w-0 truncate">{where}</span>
      <span aria-hidden>·</span>
      <span className="shrink-0">
        <Ago iso={row.at} />
      </span>
    </span>
  )
  return (
    <li className="overflow-hidden first:rounded-t-lg last:rounded-b-lg">
      <IssueLine
        code={row.tag}
        title={row.title}
        where={whereNow}
        whereTitle={row.source.name}
        severity={row.severity}
        tags={row.kind && <RowTag>{row.kind}</RowTag>}
        open={open}
        onOpen={() => setOpen(true)}
        buttonRef={button}
        className="pl-5"
        action={action(false)}
      />
      <IssueSheet
        open={open}
        onOpenChange={setOpen}
        returnFocus={() => button.current}
        code={row.tag}
        severity={row.severity}
        title={row.title}
        where={where}
        status={row.status}
        tags={row.kind && <RowTag>{row.kind}</RowTag>}
        meta={<Ago iso={row.at} />}
        footer={
          (parts || canMark || row.href || row.review) && (
            <>
              {action(true)}
              {row.href && (
                <Button size="sm" variant="ghost" className="ml-auto" asChild>
                  <Link to={row.href}>
                    Open issue page <ArrowUpRight />
                  </Link>
                </Button>
              )}
              {row.review && (
                <Button size="sm" variant="ghost" className="ml-auto" asChild>
                  <a href={row.review.url} target="_blank" rel="noopener noreferrer">
                    Open on GitHub <ArrowUpRight />
                  </a>
                </Button>
              )}
            </>
          )
        }
      >
        {parts ? (
          parts.body(row)
        ) : row.review ? (
          <ReviewDetails review={row.review} />
        ) : row.change ? (
          <ChangeValues change={row.change} />
        ) : row.issueId !== undefined ? (
          <IssueBody id={row.issueId} code={row.tag} />
        ) : (
          <IssueDetails code={row.tag} />
        )}
      </IssueSheet>
    </li>
  )
}

export function MonitorRows({
  rows,
  label,
  empty,
  parts,
}: {
  rows: MonitorRow[]
  /** The list's accessible name. */
  label: string
  /** What to say when there are no rows. */
  empty: string
  /** The action and panel body of rows that aren't issues. */
  parts?: RowParts
}) {
  const list = useRef<HTMLUListElement>(null)
  if (rows.length === 0) {
    return (
      <Card>
        <p className="px-5 py-8 text-sm text-muted">{empty}</p>
      </Card>
    )
  }
  return (
    <Card>
      <ul
        ref={list}
        tabIndex={-1}
        aria-label={label}
        className="divide-y divide-line outline-none"
      >
        {rows.map((r) => (
          <Row key={r.id} row={r} parts={parts} onGone={() => list.current?.focus()} />
        ))}
      </ul>
    </Card>
  )
}
