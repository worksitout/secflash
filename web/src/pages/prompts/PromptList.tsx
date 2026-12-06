// The Agent prompts page's list: under All prompts one section per group (its square, name and
// count), else one block; each row has the group square, the title and one line (its job, or the
// words around a match only its text has), and on the right which filtered groups it fits any value
// of. A row is a link to its own hash and opens the prompt. The pen-test chain is one entry that
// opens to its steps in order (each a row with its step). GroupMark is the small square in each
// group's chart colour (never a state colour).
// Uses: api/hooks-prompts (types), promptFilters, lib/utils, lucide-react.
// Used by: AgentPromptsPage, PromptDialog.
import { ChevronRight } from 'lucide-react'
import type { ReactNode } from 'react'
import type { AgentPrompt, PromptGroup } from '@/api/hooks-prompts'
import { cn } from '@/lib/utils'
import { CHAIN_JOB, CHAIN_TITLE, anyNote, isStep, type Picked } from './promptFilters'

const GROUP_COLOUR: Record<string, string> = {
  pentest: 'bg-kind-1',
  fix: 'bg-kind-2',
  packages: 'bg-kind-3',
  monitoring: 'bg-kind-4',
  write: 'bg-kind-6',
  compliance: 'bg-kind-5',
}

export function GroupMark({ group, big }: { group: string; big?: boolean }) {
  return (
    <span
      aria-hidden
      className={cn(
        'inline-block shrink-0',
        big ? 'size-3' : 'size-2.5',
        GROUP_COLOUR[group] ?? 'bg-muted',
      )}
    />
  )
}

function marked(text: string, words: string[]): ReactNode[] {
  if (!words.length) return [text]
  const re = new RegExp(
    `(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`,
    'ig',
  )
  return text.split(re).map((part, i) =>
    i % 2 ? (
      <mark key={i} className="bg-accent-surface text-inherit outline outline-accent-line">
        {part}
      </mark>
    ) : (
      part
    ),
  )
}

/** Under a search only the prompt's text matches, the words around the match. */
function snippet(p: AgentPrompt, words: string[]): ReactNode[] | null {
  const shown = `${p.title} ${p.job}`.toLowerCase()
  const w = words.find((x) => !shown.includes(x))
  if (!w) return null
  const flat = p.text.replace(/\s+/g, ' ')
  const i = flat.toLowerCase().indexOf(w)
  if (i < 0) return null
  let a = Math.max(0, i - 50)
  let b = Math.min(flat.length, i + w.length + 90)
  while (a > 0 && flat[a - 1] !== ' ') a--
  while (b < flat.length && flat[b] !== ' ') b++
  return [a ? '... ' : '', ...marked(flat.slice(a, b).trim(), words), b < flat.length ? ' ...' : '']
}

function Row({
  p,
  words,
  picked,
  onOpen,
}: {
  p: AgentPrompt
  words: string[]
  picked: Picked
  onOpen: (id: string) => void
}) {
  const step = isStep(p)
  // A step's filter note sits on the chain's own row.
  const note = step ? '' : anyNote(p, picked)
  return (
    <a
      href={`#${p.id}`}
      data-id={p.id}
      onClick={(e) => {
        if (e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
        e.preventDefault()
        onOpen(p.id)
      }}
      className={cn(
        'grid grid-cols-[0.625rem_minmax(0,1fr)_auto] items-start gap-3.5 border-t border-line py-2.5 pr-4.5 text-fg no-underline first:border-t-0 hover:bg-active-hover focus-visible:-outline-offset-2',
        step ? 'pl-11' : 'pl-4.5',
      )}
    >
      <span className="mt-1.5">{step ? null : <GroupMark group={p.group} />}</span>
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className="flex min-w-0 items-baseline gap-2.5 font-semibold">
          {p.step ? (
            <span className="shrink-0 font-mono text-meta font-medium text-muted">
              Step {p.step}
            </span>
          ) : null}
          <span className="truncate">{marked(p.title, words)}</span>
        </span>
        <span className="truncate text-table text-muted">
          {(words.length > 0 && snippet(p, words)) || marked(p.job, words)}
        </span>
      </span>
      <span className="pt-0.5 text-meta whitespace-nowrap text-muted">{note}</span>
    </a>
  )
}

/** The chain's own row: a button that shows or hides its steps, or plain when they always show. */
function ChainHead({
  steps,
  picked,
  open,
  onToggle,
}: {
  steps: AgentPrompt[]
  picked: Picked
  open: boolean
  onToggle?: () => void
}) {
  const note = anyNote(steps, picked)
  const inner = (
    <>
      <span className="mt-1.5">
        <GroupMark group="pentest" />
      </span>
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className="truncate font-semibold">{CHAIN_TITLE}</span>
        <span className="truncate text-table text-muted">{CHAIN_JOB}</span>
      </span>
      <span className="flex items-center gap-3 pt-0.5 text-meta whitespace-nowrap text-muted">
        {note}
        <span className="font-mono tabular-nums">
          {steps.length === 1 ? '1 step' : `${steps.length} steps`}
        </span>
        {onToggle && (
          <ChevronRight
            aria-hidden
            className={cn('size-4 transition-transform', open && 'rotate-90')}
          />
        )}
      </span>
    </>
  )
  const box =
    'grid w-full grid-cols-[0.625rem_minmax(0,1fr)_auto] items-start gap-3.5 px-4.5 py-2.5 text-left text-fg'
  if (!onToggle) return <div className={box}>{inner}</div>
  return (
    <button
      type="button"
      aria-expanded={open}
      onClick={onToggle}
      className={cn(box, 'cursor-pointer hover:bg-active-hover focus-visible:-outline-offset-2')}
    >
      {inner}
    </button>
  )
}

export function PromptList({
  prompts,
  groups,
  grouped,
  q,
  picked,
  onOpen,
  chainOpen,
  onToggleChain,
}: {
  prompts: AgentPrompt[]
  groups: PromptGroup[]
  /** All prompts: one section per group. */
  grouped: boolean
  q: string
  picked: Picked
  onOpen: (id: string) => void
  /** Whether the chain's steps show under its row. */
  chainOpen: boolean
  /** Shows or hides the steps; none when they always show (the chain's own place, a search). */
  onToggleChain?: () => void
}) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean)
  const rows = (list: AgentPrompt[]) => {
    const steps = list.filter(isStep)
    const rest = list.filter((p) => !isStep(p))
    const row = (p: AgentPrompt) => (
      <Row key={p.id} p={p} words={words} picked={picked} onOpen={onOpen} />
    )
    return (
      <div className="surface overflow-hidden rounded-md border border-line">
        {steps.length > 0 && (
          <div>
            <ChainHead steps={steps} picked={picked} open={chainOpen} onToggle={onToggleChain} />
            {chainOpen && (
              <div role="list" aria-label="Pen-test steps" className="border-t border-line">
                {steps.map((p) => (
                  <div role="listitem" key={p.id} className="border-t border-line first:border-t-0">
                    {row(p)}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
        {rest.map(row)}
      </div>
    )
  }
  if (!grouped) return rows(prompts)
  return (
    <>
      {groups.map((g) => {
        const inGroup = prompts.filter((p) => p.group === g.id)
        if (!inGroup.length) return null
        return (
          <section key={g.id} aria-labelledby={`lsh-${g.id}`} className="mt-7.5 first:mt-0">
            <h2 id={`lsh-${g.id}`} className="mb-2.5 flex items-center gap-2.5 text-title">
              <GroupMark group={g.id} />
              <span>{g.label}</span>
              <span className="font-mono text-meta font-normal text-muted">{inGroup.length}</span>
            </h2>
            {rows(inGroup)}
          </section>
        )
      })}
    </>
  )
}
