// IssuePage (/issues/:id): one issue in one card, laid out as the issue panel is: a head band (code,
// severity, status, confidence, marks, the title, the location), a strip of facts (the app, first
// seen, last checked, "GitHub #123" or the tracker issue), then sections with a hairline between
// them: what it is, its code's labels (OWASP, CWE, NIST SP 800-53, ATT&CK), confidence, how to
// fix, the evidence in its one container, status with the actions (Re-check runs only this
// issue's check: queue the scan, poll it, toast and refetch; an issue of the site content watch
// has "This change is ours" in its place, which makes the page as it is now the baseline), who
// works it and the timeline. An unknown ID shows "Issue not found"
// with a way back.
// Uses: hooks, AssigneePicker, SnoozeDialog, IssueTimeline, CodeBlock, IssueSheet (MetaStrip),
// report (Codes, Evidence, Flow, Places), SeverityBadge, IgnoreDialog, GithubIssueLink,
// TrackerIssueLink, MarkExpected (its tooltip), TopStrip, NotFound, Confidence, codes (CodeGuide,
// CodeLabels).
// Used by: src/App.tsx routes.
import { useQueryClient } from '@tanstack/react-query'
import { AlarmClock, Check, CircleCheck, EyeOff, RotateCcw, ThumbsUp } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useParams } from 'react-router'
import { toast } from 'sonner'
import { CATEGORY_LABEL } from '@/api/types'
import {
  fetchIssue,
  useAcceptChange,
  useIssue,
  useRecheck,
  useScan,
  useSetIssueStatus,
} from '@/api/hooks'
import { snoozeIssues } from '@/api/snooze'
import { Ago } from '@/components/Ago'
import { AssigneeSelect } from '@/components/AssigneePicker'
import { CodeBlock } from '@/components/CodeBlock'
import { SECTIONS } from '@/components/codes/CodeGuide'
import { CodeLabels } from '@/components/codes/CodeLabels'
import { ConfidenceMark, ConfidenceNote } from '@/components/Confidence'
import { IgnoreDialog } from '@/components/IgnoreDialog'
import { GithubIssueLink } from '@/components/GithubIssueLink'
import { SurfaceMapLink } from '@/components/SurfaceMapLink'
import { TrackerIssueLink } from '@/components/TrackerIssueLink'
import { MetaAppLink, MetaStrip, StatusPill } from '@/components/IssueSheet'
import { IssueTimeline } from '@/components/IssueTimeline'
import { MARK_TIP } from '@/components/MarkExpected'
import { DetailError } from '@/components/NotFound'
import { CodeChip } from '@/components/report/Codes'
import { EVIDENCE_FACTS, EVIDENCE_GROUPS, EvidenceBox } from '@/components/report/Evidence'
import { FlowBlock } from '@/components/report/Flow'
import { placeFlows } from '@/components/report/flowFormat'
import { keyPlaces, PlacesBlock, shownPlace } from '@/components/report/Places'
import { useShell } from '@/components/ShellContext'
import {
  ExposureBadge,
  isPossible,
  PossibleBadge,
  SeverityBadge,
} from '@/components/SeverityBadge'
import { PageSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { SnoozeDialog } from '@/components/SnoozeDialog'
import { StripCrumbs } from '@/components/TopStrip'
import { Tooltip } from '@/components/ui/tooltip'
import { cn, dateOnly, errorText } from '@/lib/utils'

/** Issues of the site content watch: it looks again on its own timer, so they have no re-check. */
const SITE_WATCH = 'site_watch'
/** The one of them a person can't accept: the list decides whether the address is on it. */
const ON_THE_LIST = 'sitewatch.listed'

const HEADING = 'font-sans text-xs font-semibold tracking-[0.06em] text-muted uppercase'

/** One part of the page's one card: a small heading, then its content. */
function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="grid grid-cols-[minmax(0,1fr)] gap-2.5">
      <h2 className={HEADING}>{title}</h2>
      {children}
    </section>
  )
}

function evidenceText(v: unknown): string {
  return typeof v === 'string' ? v : JSON.stringify(v, null, 2)
}

/** The evidence as stored, key by key, in the one Evidence container. */
function Evidence({ data }: { data: Record<string, unknown> }) {
  // A code finding's data flow reads as steps (as in the report), not as its stored JSON.
  const flows = placeFlows(data)
  // A leaked key's places read as a list; with one place the evidence already names it.
  const listed = keyPlaces(data).places.length > 0
  const entries = Object.entries(data).filter(
    ([k]) =>
      (k !== 'flows' || flows.length === 0) &&
      !(listed && (k === 'places' || k === 'places_count')),
  )
  if (entries.length === 0)
    return (
      <Section title="Evidence">
        <p className="text-sm text-muted">No extra evidence for this one.</p>
      </Section>
    )
  return (
    <EvidenceBox flat as="h2">
      <div className={EVIDENCE_GROUPS}>
        <dl className={cn(EVIDENCE_FACTS, 'font-mono')}>
          {entries.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-muted [overflow-wrap:anywhere]">{k}</dt>
              <dd className="min-w-0 whitespace-pre-wrap [overflow-wrap:anywhere]">
                {evidenceText(v)}
              </dd>
            </div>
          ))}
        </dl>
        <FlowBlock flows={flows} />
        <PlacesBlock evidence={data} />
      </div>
    </EvidenceBox>
  )
}

export default function IssuePage() {
  const id = Number(useParams().id)
  const shell = useShell()
  const issue = useIssue(id)
  const qc = useQueryClient()
  const recheck = useRecheck()
  const setStatus = useSetIssueStatus(id)
  const acceptChange = useAcceptChange(id)
  const [scanId, setScanId] = useState<number | null>(null)
  const [ignoring, setIgnoring] = useState(false)
  const [snoozing, setSnoozing] = useState(false)
  const [snoozeBusy, setSnoozeBusy] = useState(false)
  const scan = useScan(scanId ?? 0, scanId !== null)

  // Poll the re-check scan until it finishes, then tell the person what happened.
  useEffect(() => {
    const s = scan.data
    if (scanId === null || !s || (s.status !== 'done' && s.status !== 'failed')) return
    setScanId(null)
    void qc.invalidateQueries({ queryKey: ['issues'] })
    if (s.status === 'failed') {
      toast.error(s.error || 'The re-check failed')
      return
    }
    void qc
      .fetchQuery({ queryKey: ['issue', id], queryFn: () => fetchIssue(id), staleTime: 0 })
      .then((fresh) => {
        qc.setQueryData(['issue', id], fresh)
        if (fresh.status === 'fixed') toast.success('Fixed. This issue is gone.')
        else toast('Still there. The check found it again.')
      })
  }, [scan.data, scanId, id, qc])

  if (issue.isLoading) return <PageSkeleton />
  if (!issue.data)
    return <DetailError query={issue} noun="issue" back={{ to: '/issues', label: 'All issues' }} />
  const it = issue.data
  const checking = scanId !== null || recheck.isPending

  return (
    <div className="max-w-4xl">
      <StripCrumbs
        items={[
          shell.appId !== null
            ? { to: `/apps/${shell.appId}/overview`, label: it.app_name || 'Back' }
            : { to: '/issues', label: 'Issues' },
          { label: it.title },
        ]}
      />
      {/* One card, top to bottom as in the issue panel: head band, strip of facts, sections. */}
      <Card className="overflow-hidden">
        <header data-issue-head className="border-b border-line bg-subhead px-6 py-5">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm text-muted">
            {it.code && <CodeChip code={it.code} />}
            <SeverityBadge severity={it.severity} />
            <StatusPill status={it.status} />
            <ConfidenceMark of={it} />
            {isPossible(it.evidence) && <PossibleBadge />}
            <ExposureBadge evidence={it.evidence} />
            <span className="capitalize">{CATEGORY_LABEL[it.category] ?? it.category}</span>
          </div>
          <h1 className="mt-3 text-display tracking-tight [overflow-wrap:anywhere]">{it.title}</h1>
          <p className="mt-2 font-mono text-xs text-muted [overflow-wrap:anywhere]">
            {shownPlace(it.location, it.evidence)}
          </p>
        </header>
        <MetaStrip className="px-6">
          {it.app_name && <MetaAppLink appId={it.app_id} name={it.app_name} />}
          <Ago iso={it.first_seen} prefix="First seen " />
          {it.status !== 'fixed' && <Ago iso={it.last_seen} prefix="Last checked " />}
          {it.github_issue && <GithubIssueLink issue={it.github_issue} />}
          {it.tracker_issue && <TrackerIssueLink issue={it.tracker_issue} />}
        </MetaStrip>
        <div className={cn(SECTIONS, 'px-6 py-5')} data-issue-body>
          <Section title="What it is and why it matters">
            <p className="max-w-2xl">{it.summary}</p>
          </Section>

          {it.code && <CodeLabels code={it.code} heading={HEADING} />}

          {it.confidence && (
            <Section title="Confidence">
              <ConfidenceNote of={it} className="max-w-2xl" />
            </Section>
          )}

          <Section title="How to fix">
            {it.fix ? (
              <CodeBlock text={it.fix} />
            ) : (
              <p className="text-sm text-muted">No fix text for this one.</p>
            )}
          </Section>

          <Evidence data={it.evidence} />

          <Section title="Status">
            <div className="flex flex-wrap items-center gap-3">
              <StatusPill status={it.status} />
              {it.status === 'expected' && (
                <span className="text-sm text-muted">
                  Left out of open lists, scores and alerts, also on later scans.
                </span>
              )}
              {it.status === 'snoozed' && (
                <span className="text-sm text-muted">
                  Hidden until {dateOnly(it.snoozed_until)}, then open again
                  {it.snooze_reason ? `. ${it.snooze_reason}` : ''}.
                </span>
              )}
              {it.status === 'ignored' && it.ignored_reason && (
                <span className="text-sm text-muted">Reason: {it.ignored_reason}</span>
              )}
              {it.status === 'fixed' && it.manual_fixed && (
                <span className="text-sm text-muted">
                  Marked fixed by you. The next scan of this check confirms it, or reopens it if the
                  problem is still there.
                </span>
              )}
              <div className="ml-auto flex gap-2">
                <SurfaceMapLink appId={it.app_id} source={it.source} />
                {it.status === 'ignored' ||
                it.status === 'expected' ||
                it.status === 'snoozed' ||
                (it.status === 'fixed' && it.manual_fixed) ? (
                  <Button
                    variant="secondary"
                    disabled={setStatus.isPending}
                    onClick={() =>
                      setStatus.mutate(
                        { status: 'open' },
                        { onError: (e) => toast.error(errorText(e)) },
                      )
                    }
                  >
                    <RotateCcw /> {it.status === 'snoozed' ? 'Open now' : 'Reopen'}
                  </Button>
                ) : (
                  <>
                    {it.status === 'open' && it.source !== 'uptime' && (
                      <Tooltip content={MARK_TIP}>
                        <Button
                          variant="secondary"
                          disabled={setStatus.isPending}
                          onClick={() =>
                            setStatus.mutate(
                              { status: 'expected' },
                              {
                                onSuccess: () =>
                                  toast.success('Marked as expected', {
                                    action: {
                                      label: 'Undo',
                                      onClick: () =>
                                        setStatus.mutate(
                                          { status: 'open' },
                                          { onError: (e) => toast.error(errorText(e)) },
                                        ),
                                    },
                                  }),
                                onError: (e) => toast.error(errorText(e)),
                              },
                            )
                          }
                        >
                          <ThumbsUp /> Mark as expected
                        </Button>
                      </Tooltip>
                    )}
                    {it.status === 'open' && it.source !== 'uptime' && (
                      <Button variant="secondary" onClick={() => setSnoozing(true)}>
                        <AlarmClock /> Snooze
                      </Button>
                    )}
                    {it.status === 'open' && (
                      <Button variant="secondary" onClick={() => setIgnoring(true)}>
                        <EyeOff /> Ignore with reason
                      </Button>
                    )}
                    {it.source === 'uptime' ? (
                      // Gatus checks on its own and closes this issue itself.
                      <span className="self-center text-sm text-muted">
                        Closes by itself when the uptime checks pass again.
                      </span>
                    ) : it.source === SITE_WATCH ? (
                      it.status === 'open' &&
                      it.check_id !== ON_THE_LIST && (
                        <Button
                          disabled={acceptChange.isPending}
                          onClick={() =>
                            acceptChange.mutate(undefined, {
                              onSuccess: () => toast.success('Baseline updated'),
                              onError: (e) => toast.error(errorText(e)),
                            })
                          }
                        >
                          <Check /> This change is ours
                        </Button>
                      )
                    ) : (
                      <Button
                        disabled={checking}
                        onClick={() =>
                          recheck.mutate(id, {
                            onSuccess: (s) => {
                              setScanId(s.id)
                              toast('Re-check started')
                            },
                            onError: (e) => toast.error(errorText(e)),
                          })
                        }
                      >
                        <CircleCheck />
                        {checking ? 'Checking...' : 'Re-check'}
                      </Button>
                    )}
                  </>
                )}
          </div>
        </div>
      </Section>

      <Section title="Assigned to">
        <AssigneeSelect issueId={it.id} assigneeId={it.assignee_id} />
      </Section>

      <Section title="Timeline">
        <IssueTimeline issue={it} />
      </Section>
        </div>
      </Card>

      <SnoozeDialog
        key={String(snoozing)}
        open={snoozing}
        onOpenChange={setSnoozing}
        busy={snoozeBusy}
        onSubmit={(until, reason) => {
          setSnoozeBusy(true)
          snoozeIssues([id], until, reason)
            .then(() => {
              setSnoozing(false)
              toast.success(`Snoozed until ${dateOnly(`${until}T12:00:00Z`)}`)
            })
            .catch((e: unknown) => toast.error(errorText(e)))
            .finally(() => setSnoozeBusy(false))
        }}
      />

      <IgnoreDialog
        open={ignoring}
        onOpenChange={setIgnoring}
        busy={setStatus.isPending}
        onSubmit={(reason) =>
          setStatus.mutate(
            { status: 'ignored', reason },
            {
              onSuccess: () => {
                setIgnoring(false)
                toast.success('Issue ignored')
              },
              onError: (e) => toast.error(errorText(e)),
            },
          )
        }
      />
    </div>
  )
}
