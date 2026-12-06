// One SF code's written guide, the parts the code panel and the docs Issue codes page share: the
// fix per stack as tabs with a Copy button (StackExamples), the "might be a false alarm" note and
// the reference links; CodeGuide puts them together with why it matters and the fix steps (with
// Copy). An issue panel passes the check's own fix text and the evidence, and may have no code.
// Uses: lucide-react, ui/tabs, CodeBlock (CopyButton), lib/issueCodes. Used by: CodeSheet, IssueSheet,
// report/FindingBody, pages/docs/IssueCodesArticle.
import { ExternalLink } from 'lucide-react'
import type { ReactNode } from 'react'
import { CopyButton } from '@/components/CodeBlock'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import type { CodeSnippet, IssueCode } from '@/lib/issueCodes'
import { cn } from '@/lib/utils'

const LABEL = 'text-xs font-semibold tracking-[0.06em] text-muted uppercase'

/** An issue panel's body as sections: the same space above and below each, a hairline between.
 * A row of chips (`data-labels`) stays with the section under it. A nested list of sections (the
 * guide inside the issue's own parts) carries on the same rhythm. */
export const SECTIONS =
  'grid grid-cols-[minmax(0,1fr)] [&>*]:py-4 [&>*:first-child]:pt-0 [&>*:last-child]:pb-0 [&>*+*]:border-t [&>*+*]:border-line [&>[data-labels]]:pb-3[&>[data-labels]+*]:border-t-0 [&>[data-labels]+*]:pt-0'

/** The snippet and the per-stack examples as one list, without the snippet repeated. */
export function codeSamples(c: Pick<IssueCode, 'snippet' | 'examples'>): CodeSnippet[] {
  const out = [...c.examples]
  if (c.snippet && !out.some((e) => e.code === c.snippet!.code)) out.unshift(c.snippet)
  return out
}

function Sample({ s }: { s: CodeSnippet }) {
  return (
    <div className="rounded-md border border-line bg-page">
      <div className="flex items-center justify-between gap-3 border-b border-line py-1.5 pr-1.5 pl-3">
        <span className="font-mono text-[0.7188rem] text-muted">{s.lang}</span>
        <CopyButton text={s.code} />
      </div>
      <pre className="overflow-x-auto px-3.5 py-3 font-mono text-[0.7812rem] leading-relaxed">
        {s.code}
      </pre>
    </div>
  )
}

/** The fix for each stack: tabs when there is more than one, else the one sample. */
export function StackExamples({ samples }: { samples: CodeSnippet[] }) {
  if (!samples.length) return null
  if (samples.length === 1) return <Sample s={samples[0]} />
  return (
    <Tabs defaultValue="0">
      <TabsList aria-label="Stack" className="mb-2 flex-wrap pb-2">
        {samples.map((s, i) => (
          <TabsTrigger key={`${s.lang}-${i}`} value={String(i)} className="px-2.5 py-1 text-xs">
            {s.lang}
          </TabsTrigger>
        ))}
      </TabsList>
      {samples.map((s, i) => (
        <TabsContent key={`${s.lang}-${i}`} value={String(i)}>
          <Sample s={s} />
        </TabsContent>
      ))}
    </Tabs>
  )
}

export function FalseAlarm({ text, className }: { text: string; className?: string }) {
  if (!text) return null
  return (
    <p className={cn('text-sm leading-relaxed text-muted', className)} data-false-alarm>
      <span className="font-semibold text-fg">Might be a false alarm: </span>
      {text}
    </p>
  )
}

export function CodeRefs({ refs }: { refs: IssueCode['refs'] }) {
  if (!refs.length) return null
  return (
    <ul className="grid gap-1 text-sm">
      {refs.map((r) => (
        <li key={r.url}>
          <a
            href={r.url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 text-link underline underline-offset-2 hover:text-fg"
          >
            {r.label}
            <ExternalLink className="size-3.5 shrink-0" aria-hidden />
          </a>
        </li>
      ))}
    </ul>
  )
}

/** A titled part of a panel, with room for a control (Copy) on its title line. */
export function Part({
  title,
  aside,
  children,
}: {
  title: string
  aside?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="grid grid-cols-[minmax(0,1fr)] gap-2">
      <div className="flex min-h-6 items-center justify-between gap-3">
        <h3 className={LABEL}>{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  )
}

/** The fix's words as one text to copy: numbered when there are several steps. */
export function stepsText(steps: string[]): string {
  return steps.length === 1 ? steps[0] : steps.map((s, i) => `${i + 1}. ${s}`).join('\n')
}

/** Copy on a panel's How to fix line. */
export function CopySteps({ text }: { text: string }) {
  return <CopyButton text={text} ariaLabel="Copy the fix steps" />
}

/** Why it matters, how to fix (the check's own text or the steps, then the stack examples), the
 * evidence when given, false alarms, references. */
export function CodeGuide({
  c,
  fix,
  evidence,
  stepsTitle = 'How to fix',
  divided,
}: {
  /** In an issue panel: the parts are sections with a hairline between them. */
  divided?: boolean
  c: IssueCode | undefined
  /** The check's own fix for this finding: said instead of the code's general steps. */
  fix?: string
  evidence?: ReactNode
  /** What the steps are, when they aren't a fix (a detection's are what to check). */
  stepsTitle?: string
}) {
  const samples = c ? codeSamples(c) : []
  const steps = c?.steps ?? []
  const hasText = c?.why || steps.length || fix
  return (
    <div className={divided ? SECTIONS : 'grid grid-cols-[minmax(0,1fr)] gap-6'}>
      {c?.why && (
        <Part title="Why it matters">
          <p className="text-sm leading-relaxed">{c.why}</p>
        </Part>
      )}
      {(fix || steps.length > 0 || samples.length > 0) && (
        <Part
          title={stepsTitle}
          aside={(fix || steps.length > 0) && <CopySteps text={fix || stepsText(steps)} />}
        >
          {fix ? (
            <p className="text-sm leading-relaxed whitespace-pre-wrap">{fix}</p>
          ) : (
            steps.length > 0 && (
              <ol className="ml-5 grid list-decimal gap-1 text-sm leading-relaxed">
                {steps.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ol>
            )
          )}
          <StackExamples samples={samples} />
        </Part>
      )}
      {!hasText && (
        <p className="text-sm leading-relaxed text-muted">
          No written guide for this code yet. Use the finding's evidence and the check's fix text.
        </p>
      )}
      {evidence}
      {c?.false_alarm && (
        <Part title="When it may not be a problem">
          <p className="text-sm leading-relaxed" data-false-alarm>
            {c.false_alarm}
          </p>
        </Part>
      )}
      {c && c.refs.length > 0 && (
        <Part title="References">
          <CodeRefs refs={c.refs} />
        </Part>
      )}
    </div>
  )
}
