// DocsToc: the right "On this page" list for the current doc page. Lists its headings with their
// teal section numbers, indents h3s under h2s, and marks the one the reader is on (from the
// scroll-spy) with a teal line and tint. A title's " · " tail (an issue-code range) goes on its own
// mono line. Clicking scrolls to the heading; a long list scrolls inside its sticky box. Accordion
// sections are left out.
// Uses: content (DocBlock), lucide-react, lib/utils. Used by: DocsReader.
import { ListTree } from 'lucide-react'
import { type DocBlock, blockNumbers } from './content'
import { cn } from '@/lib/utils'

export function DocsToc({
  blocks,
  activeId,
  onJump,
}: {
  blocks: DocBlock[]
  activeId: string | null
  onJump: (id: string) => void
}) {
  const nums = blockNumbers(blocks)
  // Accordion (look-up) sections stay out of the list: it names the page's sections only.
  const shown = blocks.filter((b) => !b.fold)
  if (shown.length <= 1) return <div className="hidden w-48 shrink-0 xl:block" aria-hidden />
  return (
    <aside className="hidden w-48 shrink-0 xl:block">
      <div className="sticky top-[calc(var(--sticky-top)+2rem)] flex max-h-[calc(100vh-var(--sticky-top)-4rem)] flex-col">
        <div className="mb-3 flex items-center gap-2 px-1">
          <ListTree className="size-4 text-accent" aria-hidden />
          <span className="text-xs font-semibold tracking-[0.08em] text-fg uppercase">
            On this page
          </span>
        </div>
        <ul className="min-h-0 space-y-0.5 overflow-y-auto border-l border-line pr-1">
          {shown.map((b) => {
            const [title, tail] = b.title.split(' · ')
            const active = b.id === activeId
            const h3 = b.level === 3
            return (
              <li key={b.id} className={cn(!h3 && 'pt-1 first:pt-0')}>
                <button
                  type="button"
                  onClick={() => onJump(b.id)}
                  aria-current={active ? 'location' : undefined}
                  className={cn(
                    '-ml-px flex w-full gap-2.5 rounded-r-md border-l-2 py-1.5 pr-2 text-left leading-snug transition-colors',
                    h3 ? 'pl-6 text-[0.8125rem]' : 'pl-3 text-sm',
                    active
                      ? 'border-accent bg-accent-surface font-semibold text-fg'
                      : cn(
                          'border-transparent hover:bg-active-hover hover:text-fg',
                          h3 ? 'text-muted' : 'font-medium text-prose',
                        ),
                  )}
                >
                  <span className="mt-px shrink-0 font-mono text-xs font-semibold text-accent tabular-nums">
                    {nums[b.id]}
                  </span>
                  <span className="min-w-0">
                    {title}
                    {tail && (
                      <span className="mt-0.5 block font-mono text-[0.6875rem] font-normal text-muted">
                        {tail}
                      </span>
                    )}
                  </span>
                </button>
              </li>
            )
          })}
        </ul>
      </div>
    </aside>
  )
}
