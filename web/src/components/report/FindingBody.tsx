// The detail of a finding: the facts line (which check, confidence, also found by, first seen, the
// OWASP Top 10 category and ATT&CK technique chips), then What it means, What we found, Why it matters, How to fix (with
// Copy), Evidence, the false-alarm note, references and where the text comes from. With no preset
// text the check's own fix text shows, else a pointer to the evidence and the check's docs.
// `panel` is the look inside the issue panel: one flat column of sections with a hairline between
// them (the check and first seen are in the panel's strip, see ReportSheet). Without it, it's the printed
// form: a plain tinted well with bordered blocks, side by side from 1280px, evidence right after the
// finding. FindingActions is the panel's footer: Copy fix prompt, Re-check, Mark as expected,
// Ignore…, Open issue, plus "GitHub #123" when the GitHub issues sync opened one.
// Uses: lucide-react, react-router, sonner, hooks (useRecheck, useSetIssueStatus), IgnoreDialog,
// GithubIssueLink, TrackerIssueLink, MarkExpected, ui/button, codes/CodeGuide, lib/issueCodes,
// report (Block, Codes, Evidence, util), src/api/report.
// Used by: report/FindingRow (printing), report/ReportSheet.
import { useQueryClient } from '@tanstack/react-query'
import {
  ArrowUpRight,
  BookCheck,
  Bot,
  Copy,
  EyeOff,
  FileQuestion,
  Gauge,
  History,
  Radar,
  RefreshCw,
  Signal,
  Wrench,
} from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useRecheck, useSetIssueStatus } from '@/api/hooks'
import type { Row } from '@/api/report'
import { GithubIssueLink } from '@/components/GithubIssueLink'
import { TrackerIssueLink } from '@/components/TrackerIssueLink'
import {
  CodeRefs,
  codeSamples,
  CopySteps,
  SECTIONS,
  StackExamples,
  stepsText,
} from '@/components/codes/CodeGuide'
import { IgnoreDialog } from '@/components/IgnoreDialog'
import { IssueExpectedAction, type OnGone } from '@/components/MarkExpected'
import { Button } from '@/components/ui/button'
import { confidenceLabel, isConfidence } from '@/lib/confidence'
import { codeInfo } from '@/lib/issueCodes'
import { errorText } from '@/lib/utils'
import { Block, copy } from './Block'
import { AttackChip, OwaspChip } from './Codes'
import { EvidenceBlock } from './Evidence'

import { seenText } from './util'

/** A prompt for an AI coding assistant with everything it needs to fix this one finding: the
 * check's own fix_prompt when it wrote one, else one built from the row. */
export function fixPrompt(row: Row, appUrl: string): string {
  const own = (row.evidence as Record<string, unknown> | null)?.fix_prompt
  if (typeof own === 'string' && own.trim())
    return `${own.trim()}\n\nSecFlash code ${row.code} (${appUrl}).`
  const lines = [
    `Fix this security/quality issue in my app (${appUrl}). SecFlash code ${row.code}: ${row.title}.`,
    '',
    `Where: ${row.locations.join(', ') || row.where}`,
    `What was found: ${row.found}`,
    '',
    'Evidence:',
    row.evidence_text,
  ]
  if (row.preset) {
    lines.push('', `Why it matters: ${row.preset.why}`, '', 'Suggested fix:')
    lines.push(...row.preset.steps.map((s, i) => `${i + 1}. ${s}`))
    if (row.preset.snippet) lines.push('', `${row.preset.snippet.lang}:`, row.preset.snippet.code)
  } else if (row.fix) {
    lines.push('', 'Suggested fix:', row.fix)
  }
  lines.push('', 'Make the smallest change that fixes it, and tell me how to verify it.')
  return lines.join('\n')
}

function TextSource({ row }: { row: Row }) {
  const cls = 'inline-flex items-center gap-1.5 text-xs text-muted mr-auto'
  if (row.text === 'preset')
    return (
      <span className={cls}>
        <BookCheck className="size-[13px]" aria-hidden />
        SecFlash text for {row.code}
      </span>
    )
  if (row.text === 'check')
    return (
      <span className={cls}>
        <Wrench className="size-[13px]" aria-hidden />
        Fix text from the {row.source_label} result · no SecFlash guide for {row.code} yet
      </span>
    )
  return (
    <span className={cls}>
      <FileQuestion className="size-[13px]" aria-hidden />
      No written guide for {row.code} yet
    </span>
  )
}

function NoGuide({ row }: { row: Row }) {
  return (
    <div className="flex items-start gap-2.5 text-[0.8438rem] text-muted">
      <FileQuestion className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div>
        There’s no written guide for {row.code} yet. Until then, use the evidence above and the
        check’s docs page.{' '}
        <Link to="/docs" className="text-fg">
          Docs: {row.source_label}
        </Link>
      </div>
    </div>
  )
}

/** The quiet teal family of the footer actions: one fill, one outline, two text buttons. */
const ACT = {
  fill: 'border border-accent-line bg-accent-surface text-fg hover:bg-hover [&_svg]:text-accent',
  line: 'border border-accent-line bg-transparent text-fg hover:bg-accent-surface [&_svg]:text-accent',
  text: 'text-muted hover:bg-accent-surface hover:text-fg',
}

/** Why it matters and How to fix, from the preset or the check, whichever this row has. */
function Guide({ row, panel }: { row: Row; panel?: boolean }) {
  const p = row.preset
  const samples = p ? codeSamples({ snippet: p.snippet, examples: p.examples ?? [] }) : []
  if (p)
    return (
      <>
        <Block title="Why it matters" flat={panel}>
          <p>{p.why}</p>
        </Block>
        <Block
          title="How to fix"
          flat={panel}
          aside={panel && <CopySteps text={stepsText(p.steps)} />}
        >
          <ol className="grid list-decimal gap-1 pl-[18px]">
            {p.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
          {panel ? (
            <div className="mt-3">
              <StackExamples samples={samples} />
            </div>
          ) : (
            p.snippet && (
              <div className="mt-2.5">
                <div className="mb-1 flex items-center justify-between font-mono text-[0.7188rem] text-muted">
                  <span>{p.snippet.lang}</span>
                  <button
                    type="button"
                    data-no-print
                    className="inline-flex cursor-pointer items-center gap-1 text-muted hover:text-fg"
                    onClick={() => void copy(p.snippet!.code, 'Snippet copied')}
                  >
                    <Copy className="size-3" aria-hidden /> Copy
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-md border border-line bg-page px-3.5 py-3 text-[0.7812rem] leading-relaxed">
                  {p.snippet.code}
                </pre>
              </div>
            )
          )}
        </Block>
      </>
    )
  if (row.text === 'check')
    return (
      <Block
        title="How to fix"
        wide
        flat={panel}
        aside={panel && row.fix ? <CopySteps text={row.fix} /> : undefined}
      >
        <p className="max-w-[90ch] whitespace-pre-wrap">{row.fix}</p>
      </Block>
    )
  return (
    <Block title="Why it matters and how to fix" wide flat={panel}>
      <NoGuide row={row} />
    </Block>
  )
}

/** The OWASP and ATT&CK chips at the end of the facts line. */
const LABEL_CHIP =
  'h-6 border-accent-line bg-accent-surface px-2 text-accent hover:border-accent hover:text-accent'

export function FindingBody({ row, panel }: { row: Row; panel?: boolean }) {
  // Each fact is its own small white chip with a teal icon, so the line reads as separate tags.
  const facts =
    'inline-flex h-6 items-center gap-1.5 rounded-sm border border-line bg-card px-2 text-fg [&>svg]:text-accent'
  const c = panel ? codeInfo(row.code) : undefined
  const techniques = codeInfo(row.code)?.attack ?? []
  const meaning = c && !c.why.startsWith(c.meaning) ? c.meaning : ''
  const falseAlarm = panel ? row.preset?.false_alarm || c?.false_alarm : ''
  const refs = panel ? (row.preset?.refs ?? c?.refs ?? []) : []
  // In the panel the check and "First seen" are in the strip under the head (ReportSheet).
  const hasLabels =
    isConfidence(row.confidence) ||
    !!row.zap_confidence ||
    row.also_found_by.length > 0 ||
    (row.owasp ?? []).length > 0 ||
    techniques.length > 0
  const factsLine = (!panel || hasLabels) && (
    <div
      data-labels={panel || undefined}
      className={
        panel
          ? 'flex flex-wrap items-center gap-2 text-[0.7812rem]'
          : 'flex flex-wrap items-center gap-2 pt-2 pb-3 text-[0.7812rem]'
      }
    >
      {!panel && (
        <span className={facts}>
          <Radar className="size-[13px]" aria-hidden />
          {row.source_label}
        </span>
      )}
      {isConfidence(row.confidence) && (
        <span
          className={facts}
          data-confidence-fact
          title={[row.confidence_reason, row.confidence_hint].filter(Boolean).join(' ')}
        >
          <Signal className="size-[13px]" aria-hidden />
          Confidence: {confidenceLabel(row.confidence)}
        </span>
      )}
      {row.zap_confidence && (
        <span className={facts}>
          <Gauge className="size-[13px]" aria-hidden />
          ZAP confidence: {row.zap_confidence}
        </span>
      )}
      {row.also_found_by.map((a) => (
        <span key={a} className={facts}>
          <Copy className="size-[13px]" aria-hidden />
          {a}
        </span>
      ))}
      {!panel && (
        <span className={facts}>
          <History className="size-[13px]" aria-hidden />
          {seenText(row.first_seen)}
        </span>
      )}
      {(row.owasp ?? []).length > 0 && (
        <span className="inline-flex items-center gap-1.5" data-owasp>
          {(row.owasp ?? []).map((id) => (
            <OwaspChip key={id} id={id} cwe={row.cwe} className={LABEL_CHIP} />
          ))}
        </span>
      )}
      {techniques.length > 0 && (
        <span className="inline-flex items-center gap-1.5" data-attack>
          {techniques.map((id) => (
            <AttackChip key={id} id={id} className={LABEL_CHIP} />
          ))}
        </span>
      )}
    </div>
  )
  const found = (
    <Block title="What we found" wide flat={panel}>
      <p className="max-w-[90ch]">{row.found}</p>
    </Block>
  )
  if (panel)
    return (
      <div className={SECTIONS} data-finding-detail>
        {factsLine}
        {meaning && (
          <Block title="What it means" flat>
            <p>{meaning}</p>
          </Block>
        )}
        {found}
        <Guide row={row} panel />
        <EvidenceBlock row={row} flat />
        {falseAlarm && (
          <Block title="When it may not be a problem" flat>
            <p data-false-alarm>{falseAlarm}</p>
          </Block>
        )}
        {refs.length > 0 && (
          <Block title="References" flat>
            <CodeRefs refs={refs} />
          </Block>
        )}
        <div data-text-source>
          <TextSource row={row} />
        </div>
      </div>
    )
  return (
    <div className="bg-well px-4 pt-1 pb-4 pl-11" data-finding-detail>
      {factsLine}
      <div className="grid gap-3 xl:grid-cols-2">
        {found}
        <EvidenceBlock row={row} />
        <Guide row={row} />
      </div>
      <div className="mt-4 border-t border-line pt-3">
        <TextSource row={row} />
      </div>
    </div>
  )
}

/** The panel's footer. */
export function FindingActions({
  row,
  appUrl,
  onGone,
}: {
  row: Row
  appUrl: string
  /** The row was marked as expected, or that was undone. */
  onGone: OnGone
}) {
  const qc = useQueryClient()
  const recheck = useRecheck()
  const setStatus = useSetIssueStatus(row.id)
  const [ignoring, setIgnoring] = useState(false)
  return (
    <>
      <Button
        size="sm"
        variant="ghost"
        className={ACT.fill}
        onClick={() => void copy(fixPrompt(row, appUrl), 'Fix prompt copied')}
      >
        <Bot /> Copy fix prompt
      </Button>
      {row.recheckable && row.status === 'open' && (
        <Button
          size="sm"
          variant="ghost"
          className={ACT.line}
          disabled={recheck.isPending}
          onClick={() =>
            recheck.mutate(row.id, {
              onSuccess: () => toast('Re-check started'),
              onError: (e) => toast.error(errorText(e)),
            })
          }
        >
          <RefreshCw /> Re-check
        </Button>
      )}
      <IssueExpectedAction
        labelled
        ids={[...row.finding_ids, ...(row.also_ids ?? [])]}
        status={row.status}
        onGone={onGone}
      />
      {row.status === 'open' && (
        <Button size="sm" variant="ghost" className={ACT.text} onClick={() => setIgnoring(true)}>
          <EyeOff /> Ignore…
        </Button>
      )}
      <span className="ml-auto inline-flex items-center gap-2">
        <GithubIssueLink issue={row.github_issue} className="px-2" />
        <TrackerIssueLink issue={row.tracker_issue} className="px-2" />
        <Button size="sm" variant="ghost" className={ACT.text} asChild>
          <Link to={`/issues/${row.id}`}>
            Open issue <ArrowUpRight />
          </Link>
        </Button>
      </span>
      {ignoring && (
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
                  void qc.invalidateQueries({ queryKey: ['report'] })
                },
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        />
      )}
    </>
  )
}
