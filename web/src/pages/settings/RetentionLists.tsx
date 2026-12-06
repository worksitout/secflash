// RetentionLists: the three lists under Data retention (removed after the window, always kept,
// fixed whatever is set), each a closed accordion; open, one row per item: its name, then what it
// is in muted text, a thin line between rows. Closed text stays in the page as
// hidden="until-found", so the browser's find-in-page still finds it and opens it.
// Uses: hooks-general (Retention), lucide-react, lib/utils. Used by: GeneralTab.
import { ChevronRight } from 'lucide-react'
import { useId, useLayoutEffect, useRef, useState } from 'react'
import type { Retention } from '@/api/hooks-general'
import { cn } from '@/lib/utils'

type Item = { name: string; note: string }

const upperFirst = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

/** "Sign-in attempts: 30 days" and "Speed runs (the speed trend)" as a name and its note. */
export function splitItem(text: string): Item {
  const colon = text.lastIndexOf(': ')
  if (colon > 0) return { name: text.slice(0, colon), note: upperFirst(text.slice(colon + 2)) }
  const paren = /^(.+?) \((.+)\)$/.exec(text)
  if (paren) return { name: paren[1], note: upperFirst(paren[2]) }
  return { name: text, note: '' }
}

function Fold({ title, items }: { title: string; items: Item[] }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const body = useRef<HTMLDListElement>(null)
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
  return (
    <div>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className="flex w-full cursor-pointer items-center gap-2 py-3 text-left text-sm font-semibold"
      >
        <ChevronRight
          className={cn('size-4 shrink-0 text-muted transition-transform', open && 'rotate-90')}
          aria-hidden
        />
        {title}
        <span className="ml-auto text-xs font-normal text-muted">{items.length}</span>
      </button>
      <dl id={id} ref={body} className="divide-y divide-line border-t border-line pl-6">
        {items.map((item) => (
          <div key={item.name} className="py-3">
            <dt className="text-sm font-medium">{item.name}</dt>
            {item.note && <dd className="mt-1 text-sm text-muted">{item.note}</dd>}
          </div>
        ))}
      </dl>
    </div>
  )
}

export function RetentionLists({ data }: { data: Retention }) {
  return (
    <div className="divide-y divide-line border-y border-line">
      <Fold
        title="Removed after that time"
        items={data.raw.map((r) => ({ name: r.label, note: r.what }))}
      />
      <Fold title="Always kept" items={data.kept.map(splitItem)} />
      <Fold title="Fixed, whatever is set here" items={data.fixed.map(splitItem)} />
    </div>
  )
}
