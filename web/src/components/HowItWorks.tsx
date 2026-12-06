// HowItWorks: a small "How it works" disclosure for help text that would make a page tall. One
// short line stays visible where it is used; the full text, examples and edge cases sit behind a
// button with aria-expanded, closed by default. The closed text stays in the page as
// hidden="until-found", so the browser's find-in-page still finds it and opens it.
// Uses: lucide-react, lib/utils. Used by: pages/app/settingsLayout (SettingsBlock's `more`),
// integrations/IntegrationDetail.
import { ChevronRight } from 'lucide-react'
import { type ReactNode, useId, useLayoutEffect, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

export function HowItWorks({
  label = 'How it works',
  className,
  children,
}: {
  label?: string
  className?: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const body = useRef<HTMLDivElement>(null)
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
    <div className={cn('text-sm', className)}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-muted hover:text-fg"
      >
        <ChevronRight
          className={cn('size-3.5 transition-transform', open && 'rotate-90')}
          aria-hidden
        />
        {label}
      </button>
      <div id={id} ref={body} className="mt-1.5 space-y-1.5 pl-4.5 text-muted">
        {children}
      </div>
    </div>
  )
}
