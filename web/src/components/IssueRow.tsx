// IssueRow: one issue as a single line (IssueLine: SF code, title, app and location, confidence
// bars, severity), with
// "Marked fixed by you" until a report confirms it. A click or Enter opens the panel (IssueSheet)
// with the rest: the app, first seen and last checked in its strip; what it means, the fix and the
// evidence in its body; Mark as expected, Snooze, who it is assigned to (a picker), any GitHub or
// tracker issue and the Issue page in its foot. A small
// icon (FlowMark) says the issue has a data path to see in the panel. A small
// initials mark after the title says who works it. With `select` a checkbox before it ticks the row for bulk
// actions. Mark as expected (or Bring back) shows on hover and keyboard focus, on every issue but an
// uptime one, which closes by itself.
// Uses: Ago, react-router, IssueLine, IssueSheet, SeverityBadge, FlowMark, BulkBar (SelectBox),
// AssigneePicker, IssueSnooze, GithubIssueLink, TrackerIssueLink, MarkExpected, ui/button, src/lib/utils,
// report/Places (shownPlace).
// Used by: IssueList, Issues, Home.
import { ArrowUpRight } from 'lucide-react'
import { useRef, useState } from 'react'
import { Link } from 'react-router'
import type { Finding } from '@/api/types'
import { Ago } from '@/components/Ago'
import { AssigneeMark, AssigneeSelect } from '@/components/AssigneePicker'
import { SelectBox } from '@/components/BulkBar'
import { FlowMark } from '@/components/FlowMark'
import { GithubIssueLink } from '@/components/GithubIssueLink'
import { IssueLine, RowTag } from '@/components/IssueLine'
import { IssueDetails, IssueSheet, MetaAppLink } from '@/components/IssueSheet'
import { shownPlace } from '@/components/report/Places'
import { IssueSnooze } from '@/components/IssueSnooze'
import { IssueExpectedAction } from '@/components/MarkExpected'
import { ExposureBadge, isPossible, PossibleBadge } from '@/components/SeverityBadge'
import { SurfaceMapLink } from '@/components/SurfaceMapLink'
import { TrackerIssueLink } from '@/components/TrackerIssueLink'
import { Button } from '@/components/ui/button'
import { ago, cn, dateOnly, dateTime } from '@/lib/utils'

export function IssueRow({
  issue,
  showApp = true,
  select,
}: {
  issue: Finding
  showApp?: boolean
  select?: { checked: boolean; onChange: () => void }
}) {
  const [gone, setGone] = useState(false)
  const [open, setOpen] = useState(false)
  const button = useRef<HTMLButtonElement>(null)
  if (gone) return null
  // The panel stays shut when Undo or a refused mark brings the row back.
  const leave = (isGone: boolean) => {
    setGone(isGone)
    if (isGone) setOpen(false)
  }
  const marked = issue.status === 'fixed' && issue.manual_fixed
  const where = shownPlace(issue.location, issue.evidence)
  const ids = [issue.id]
  const checked = issue.status !== 'fixed'
  const canMark = issue.source !== 'uptime'
  return (
    <div
      className={cn(
        'overflow-hidden border-b border-line first:rounded-t-lg last:rounded-b-lg last:border-b-0',
        select?.checked && 'bg-raised',
      )}
    >
      <IssueLine
        code={issue.code}
        title={issue.title}
        where={
          showApp && issue.app_name ? (
            <>
              <span className="font-sans">{issue.app_name}</span> · {where}
            </>
          ) : (
            where
          )
        }
        whereTitle={where}
        hover={checked ? `Last checked ${ago(issue.last_seen)} (${dateTime(issue.last_seen)})` : undefined}
        severity={issue.severity}
        confidence={issue}
        tags={
          <>
            {isPossible(issue.evidence) && <PossibleBadge className="shrink-0" />}
            <ExposureBadge evidence={issue.evidence} className="shrink-0" />
            <FlowMark evidence={issue.evidence} />
            {marked && (
              <RowTag title="You marked it fixed. The next report with this check confirms it, or reopens it if the problem is still there.">
                Marked fixed by you
              </RowTag>
            )}
            {issue.assignee_id != null && <AssigneeMark name={issue.assignee_name ?? ''} />}
          </>
        }
        lead={
          select && (
            <div className="flex items-center self-stretch pr-4 pl-5">
              <SelectBox
                checked={select.checked}
                onChange={select.onChange}
                label={`Select ${issue.title}`}
              />
            </div>
          )
        }
        open={open}
        onOpen={() => setOpen(true)}
        buttonRef={button}
        className={select ? undefined : 'pl-5'}
        action={
          canMark && <IssueExpectedAction ids={ids} status={issue.status} onGone={leave} />
        }
      />
      <IssueSheet
        open={open}
        onOpenChange={setOpen}
        returnFocus={() => button.current}
        code={issue.code}
        severity={issue.severity}
        title={issue.title}
        where={where}
        status={issue.status}
        tags={
          <>
            {isPossible(issue.evidence) && <PossibleBadge />}
            <ExposureBadge evidence={issue.evidence} />
          </>
        }
        confidence={issue}
        meta={
          <>
            {showApp && issue.app_name && (
              <MetaAppLink appId={issue.app_id} name={issue.app_name} />
            )}
            <Ago iso={issue.first_seen} prefix="First seen " />
            {checked && <Ago iso={issue.last_seen} prefix="Last checked " />}
            {issue.status === 'snoozed' && (
              <span>
                Snoozed until {dateOnly(issue.snoozed_until)}
                {issue.snooze_reason ? `: ${issue.snooze_reason}` : ''}
              </span>
            )}
          </>
        }
        footer={
          <>
            {canMark && (
              <IssueExpectedAction labelled ids={ids} status={issue.status} onGone={leave} />
            )}
            <IssueSnooze issue={issue} />
            <label className="inline-flex items-center gap-2 text-xs text-muted">
              Assigned to
              <AssigneeSelect
                issueId={issue.id}
                assigneeId={issue.assignee_id}
                className="h-8 w-36"
              />
            </label>
            <span className="ml-auto inline-flex items-center gap-2">
              <SurfaceMapLink appId={issue.app_id} source={issue.source} />
              <GithubIssueLink issue={issue.github_issue} className="px-2" />
              <TrackerIssueLink issue={issue.tracker_issue} className="px-2" />
              <Button size="sm" variant="ghost" asChild>
                <Link to={`/issues/${issue.id}`}>
                  Open issue page <ArrowUpRight />
                </Link>
              </Button>
            </span>
          </>
        }
      >
        <IssueDetails
          code={issue.code}
          summary={issue.summary}
          fix={issue.fix}
          confidence={issue}
          evidence={{
            evidence: issue.evidence,
            check_id: issue.check_id,
            source: issue.source,
            locations: [issue.location],
            count: 1,
          }}
        />
      </IssueSheet>
    </div>
  )
}
