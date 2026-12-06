// DocsArticle: renders one doc page from the content data: the page header, then each heading block
// with its body parts in order, then its prose, notes, numbered steps, bullet list, key/value rows,
// table, code, screenshots and external links. Each heading carries an id so the TOC and in-page
// links can scroll to it. A look-up block (fold) is a closed accordion between hairlines; it opens
// on a click, when the address names it, or when the browser's find-in-page lands inside it.
// Uses: content (DocPage/DocBlock/DocGroup/DocPart), docs/prose, docs/DocShot, react-router,
// lucide-react. Used by: DocsReader.
import { ChevronRight } from 'lucide-react'
import { useLayoutEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router'
import { cn } from '@/lib/utils'
import { type DocBlock, type DocGroup, type DocPage, type DocPart, blockNumbers } from './content'
import { DocShot } from './DocShot'
import {
  Bullets,
  Defs,
  DocCode,
  DocHeader,
  DocTableView,
  LinkList,
  Note,
  Para,
  SectionHeading,
  Steps,
} from './prose'

function Part({ part }: { part: DocPart }) {
  if ('p' in part) return <Para text={part.p} />
  if ('steps' in part) return <Steps items={part.steps} />
  if ('list' in part) return <Bullets items={part.list} />
  if ('code' in part) return <DocCode text={part.code} />
  if ('table' in part) return <DocTableView table={part.table} />
  if ('defs' in part) return <Defs items={part.defs} />
  if ('note' in part) return <Note note={part.note} />
  return <DocShot shot={part.shot} />
}

/** Everything under a block's heading. */
function BlockBody({ block }: { block: DocBlock }) {
  const note = block.note
  return (
    <>
      {block.body?.map((part, i) => (
        <Part key={i} part={part} />
      ))}
      {note?.at === 'start' && <Note note={note} />}
      {block.paras?.map((p, i) => (
        <Para key={i} text={p} />
      ))}
      {note && note.at !== 'start' && <Note note={note} />}
      {block.steps && <Steps items={block.steps} />}
      {block.list && <Bullets items={block.list} />}
      {block.defs && <Defs items={block.defs} ids={block.defIds} />}
      {block.table && <DocTableView table={block.table} />}
      {block.code && <DocCode text={block.code} />}
      {block.shots?.map((s) => (
        <DocShot key={s.id} shot={s} />
      ))}
      {block.links && <LinkList links={block.links} />}
    </>
  )
}

function Block({ block, num, first }: { block: DocBlock; num?: string; first: boolean }) {
  return (
    <section>
      <SectionHeading id={block.id} level={block.level} num={num} first={first}>
        {block.title}
      </SectionHeading>
      <BlockBody block={block} />
    </section>
  )
}

/** A closed look-up section. The body stays in the page as hidden="until-found", so find-in-page
    still reaches it and opens it. */
function FoldBlock({ block, opensRun }: { block: DocBlock; opensRun: boolean }) {
  const hash = decodeURIComponent(useLocation().hash.slice(1))
  // null until the reader toggles it: then it is open when the address names it.
  const [toggled, setOpen] = useState<boolean | null>(null)
  const open = toggled ?? hash === block.id
  const body = useRef<HTMLDivElement>(null)
  const bodyId = `${block.id}-body`
  // React only knows hidden as true/false; "until-found" is set here, before the first paint.
  useLayoutEffect(() => {
    const el = body.current
    if (!el) return
    if (open) el.removeAttribute('hidden')
    else el.setAttribute('hidden', 'until-found')
    const onFound = () => setOpen(true)
    el.addEventListener('beforematch', onFound)
    return () => el.removeEventListener('beforematch', onFound)
  }, [open])
  const Heading = block.level === 3 ? 'h4' : 'h3'
  return (
    <section
      id={block.id}
      className={cn('scroll-mt-8 border-b border-line', opensRun && 'mt-6 border-t')}
    >
      <Heading className="text-base leading-snug">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={bodyId}
          onClick={() => setOpen(!open)}
          className="flex w-full cursor-pointer items-center gap-2.5 py-3.5 text-left font-heading font-extrabold text-fg hover:text-accent"
        >
          <ChevronRight
            className={cn('size-4 shrink-0 text-muted transition-transform', open && 'rotate-90')}
            aria-hidden
          />
          {block.title}
        </button>
      </Heading>
      <div id={bodyId} ref={body} className="pb-2 pl-[1.625rem]">
        <BlockBody block={block} />
      </div>
    </section>
  )
}

export function DocsArticle({ page, group }: { page: DocPage; group?: DocGroup }) {
  const nums = blockNumbers(page.blocks)
  return (
    <article>
      <DocHeader group={group} title={page.label} summary={page.summary} />
      {page.blocks.map((b, i) =>
        b.fold ? (
          <FoldBlock key={b.id} block={b} opensRun={!page.blocks[i - 1]?.fold} />
        ) : (
          <Block key={b.id} block={b} num={nums[b.id]} first={i === 0} />
        ),
      )}
    </article>
  )
}
