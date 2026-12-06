// The open prompt on the Agent prompts page: a large dialog (90% of the window) with a fixed header
// (group mark, step and title, its place in the list, Previous / Next through the list it is given,
// Copy, Copy as MCP command with this install's prompt name, Close), a sections nav built from the
// prompt's headings with the one in view marked, and the prompt read as Markdown under a details
// table. Esc, Close and a click outside shut it; Left and Right arrows step through the list.
// Uses: ui/dialog, ui/button, CodeBlock (CopyButton), lib/mcpConnect (mcpPromptCommand),
// promptMarkdown, promptFilters, PromptList (GroupMark), lucide-react.
// Used by: AgentPromptsPage.
import { ChevronLeft, ChevronRight, SquareTerminal, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { AgentPrompt } from '@/api/hooks-prompts'
import { CopyButton } from '@/components/CodeBlock'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { mcpPromptCommand } from '@/lib/mcpConnect'
import { cn } from '@/lib/utils'
import { valueName, valuesOf } from './promptFilters'
import { render } from './promptMarkdown'
import { GroupMark } from './PromptList'

const DETAILS = 'sec-details'

function Details({ p, groupLabel }: { p: AgentPrompt; groupLabel: string }) {
  const row = (label: string, value: React.ReactNode) => (
    <tr>
      <th
        scope="row"
        className="w-36 border-b border-line py-1.5 pr-4 text-left align-top font-medium text-muted"
      >
        {label}
      </th>
      <td className="border-b border-line py-1.5 align-top text-fg [overflow-wrap:anywhere]">
        {value}
      </td>
    </tr>
  )
  const targets = valuesOf(p, 'target').map((v) => valueName('target', v))
  return (
    <table className="w-full border-collapse border-t border-line text-table">
      <tbody>
        {row(
          'Group',
          <span className="inline-flex items-center gap-2">
            <GroupMark group={p.group} />
            {groupLabel}
          </span>,
        )}
        {p.step ? row('Step', `Step ${p.step} of the pen-test chain`) : null}
        {row('Needs SecFlash', p.needs_secflash ? 'Yes' : 'No')}
        {p.hands_on ? row('Hands on', p.hands_on) : null}
        {row('Targets', targets.join(', ') || 'Any')}
        {row(
          'Tools it needs',
          p.needs.length ? (
            <span className="font-mono text-meta">{p.needs.join(', ')}</span>
          ) : (
            'None'
          ),
        )}
        {row(
          'Tasks it covers',
          p.tasks.length ? (
            <details>
              <summary className="cursor-pointer">
                {p.tasks.length === 1 ? '1 task' : `${p.tasks.length} tasks`}
              </summary>
              <ul className="mt-1.5 list-disc pl-5">
                {p.tasks.map((t) => (
                  <li key={t.id}>{t.title}</li>
                ))}
              </ul>
            </details>
          ) : (
            'None'
          ),
        )}
        {p.setup.length
          ? row('Setup files', <span className="font-mono text-meta">{p.setup.join(', ')}</span>)
          : null}
        {row('File', <span className="font-mono text-meta">{p.file}</span>)}
      </tbody>
    </table>
  )
}

function Body({ p, groupLabel }: { p: AgentPrompt; groupLabel: string }) {
  const md = useMemo(() => render(p.text, 'sec'), [p.text])
  const heads = useMemo(
    () => [
      { id: DETAILS, text: 'Details', level: 2 },
      ...md.heads.filter((h) => h.level >= 2 && h.level <= 3),
    ],
    [md],
  )
  const [current, setCurrent] = useState(DETAILS)
  const box = useRef<HTMLDivElement>(null)

  // A new prompt starts at the top.
  useEffect(() => {
    setCurrent(DETAILS)
    if (box.current) box.current.scrollTop = 0
  }, [p.id])

  function jump(id: string) {
    const scroller = box.current
    const el = document.getElementById(id)
    if (!scroller || !el) return
    scroller.scrollTop =
      id === DETAILS
        ? 0
        : el.getBoundingClientRect().top -
          scroller.getBoundingClientRect().top +
          scroller.scrollTop -
          16
    setCurrent(id)
  }

  function spy() {
    const scroller = box.current
    if (!scroller) return
    const top = scroller.getBoundingClientRect().top + 40
    let id = heads[0].id
    for (const h of heads) {
      const el = document.getElementById(h.id)
      if (el && el.getBoundingClientRect().top <= top) id = h.id
    }
    if (scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 2)
      id = heads[heads.length - 1].id
    setCurrent(id)
  }

  return (
    <div className="grid min-h-0 flex-1 grid-cols-[13.75rem_minmax(0,1fr)]">
      <nav
        aria-label="Sections"
        className="overflow-y-auto border-r border-line bg-sidebar px-2.5 pt-5 pb-10"
      >
        <ol>
          {heads.map((h) => (
            <li key={h.id}>
              <button
                type="button"
                aria-current={current === h.id || undefined}
                onClick={() => jump(h.id)}
                className={cn(
                  'block w-full cursor-pointer rounded-sm px-2.5 py-1 text-left text-table leading-snug',
                  h.level === 3 && 'pl-5.5 text-meta',
                  current === h.id ? 'state-on' : 'text-muted hover:bg-active-hover hover:text-fg',
                )}
              >
                {h.text}
              </button>
            </li>
          ))}
        </ol>
      </nav>
      <div
        ref={box}
        onScroll={spy}
        tabIndex={-1}
        data-prompt-scroll
        className="overflow-y-auto outline-none"
      >
        <article className="px-10 pt-7 pb-24 leading-relaxed text-prose [&>*]:max-w-[41rem]">
          <div id={DETAILS} className="mb-8">
            <Details p={p} groupLabel={groupLabel} />
          </div>
          {md.nodes}
        </article>
      </div>
    </div>
  )
}

export function PromptDialog({
  prompt,
  list,
  groupLabel,
  onOpen,
  onClose,
}: {
  prompt: AgentPrompt | null
  /** What Previous / Next walk: the chain for a step, else the list as filtered. */
  list: AgentPrompt[]
  groupLabel: (id: string) => string
  onOpen: (id: string) => void
  onClose: () => void
}) {
  // The last prompt stays drawn while the dialog plays its closing animation.
  const [last, setLast] = useState(prompt)
  if (prompt && prompt !== last) setLast(prompt)
  const shown = prompt ?? last
  const at = shown ? list.findIndex((x) => x.id === shown.id) : -1
  const prev = at > 0 ? list[at - 1] : null
  const next = at >= 0 ? (list[at + 1] ?? null) : (list[0] ?? null)

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
    if (e.altKey || e.ctrlKey || e.metaKey) return
    const el = e.target as HTMLElement
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable) return
    const to = e.key === 'ArrowLeft' ? prev : next
    if (to) {
      e.preventDefault()
      onOpen(to.id)
    }
  }

  return (
    <Dialog open={!!prompt} onOpenChange={(open) => !open && onClose()}>
      {shown && (
        <DialogContent
          hideClose
          aria-describedby={undefined}
          onKeyDown={onKeyDown}
          onOpenAutoFocus={(e) => {
            e.preventDefault()
            document
              .querySelector<HTMLElement>('[data-prompt-scroll]')
              ?.focus({ preventScroll: true })
          }}
          className="flex h-[90vh] w-[90vw] max-w-[87.5rem] flex-col overflow-hidden rounded-md p-0"
        >
          <header className="flex min-h-15 shrink-0 items-center gap-2 border-b border-line py-2.5 pr-3.5 pl-5.5">
            <GroupMark group={shown.group} big />
            {/* The sizes sit on the spans: DialogTitle's own size class would win a merge. */}
            <DialogTitle className="ml-1 flex min-w-0 items-baseline gap-2.5 pr-0">
              {shown.step ? (
                <span className="font-mono text-title font-medium text-muted">{shown.step}</span>
              ) : null}
              <span className="truncate text-heading">{shown.title}</span>
            </DialogTitle>
            <span className="flex-1" />
            {at >= 0 && (
              <span className="mr-1 text-meta whitespace-nowrap text-muted tabular-nums">
                {at + 1} of {list.length}
              </span>
            )}
            <Button
              variant="ghost"
              size="sm"
              aria-label="Previous prompt"
              title={prev?.title}
              disabled={!prev}
              onClick={() => prev && onOpen(prev.id)}
            >
              <ChevronLeft aria-hidden />
              Previous
            </Button>
            <Button
              variant="ghost"
              size="sm"
              aria-label="Next prompt"
              title={next?.title}
              disabled={!next}
              onClick={() => next && onOpen(next.id)}
            >
              Next
              <ChevronRight aria-hidden />
            </Button>
            <span aria-hidden className="mx-1.5 h-5.5 w-px bg-line" />
            <CopyButton
              text={shown.text}
              variant="default"
              ariaLabel={`Copy prompt, ${shown.title}`}
            />
            <CopyButton
              text={mcpPromptCommand(shown.id)}
              label="Copy as MCP command"
              icon={SquareTerminal}
            />
            <DialogClose asChild>
              <Button variant="ghost" size="sm">
                <X aria-hidden />
                Close
              </Button>
            </DialogClose>
          </header>
          <Body p={shown} groupLabel={groupLabel(shown.group)} />
        </DialogContent>
      )}
    </Dialog>
  )
}
