// The parts App settings is built from: a section (heading, a line of text, one card) whose
// blocks are split by hairlines, each block with its own title, a one-line hint (the full help
// behind a "How it works" disclosure) and Save; a labelled field; and the sticky list on the left,
// in its own panel, that jumps to a section and marks the one on screen. A jump also moves
// keyboard focus to the section, so the next Tab goes on inside it. The marked section has the
// shared "on" look (state-on) and the brand dot.
// Uses: HowItWorks, ui/active-mark, ui/card, ui/input, pages/docs/useScrollSpy, lib/utils. Used by: AppSettingsPage and the
// blocks it shows (PagesCard, ScopeCard, RepoScopeCard, DeepScanSettings).
import { HowItWorks } from '@/components/HowItWorks'
import { ActiveMark } from '@/components/ui/active-mark'
import { Card } from '@/components/ui/card'
import { Label } from '@/components/ui/input'
import { useScrollSpy } from '@/pages/docs/useScrollSpy'
import { cn } from '@/lib/utils'

export function SettingsSection({
  id,
  title,
  text,
  children,
}: {
  id: string
  title: string
  text?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <section
      id={id}
      aria-labelledby={`${id}-h`}
      tabIndex={-1}
      className="scroll-mt-8 space-y-3 outline-none"
    >
      <div>
        <h2 id={`${id}-h`} className="text-heading">
          {title}
        </h2>
        {text && <p className="text-sm text-muted">{text}</p>}
      </div>
      <Card className="divide-y divide-line">{children}</Card>
    </section>
  )
}

export function SettingsBlock({
  id,
  title,
  hint,
  more,
  className,
  children,
}: {
  /** Anchor for links straight to this block (/apps/3/settings#github-repo). */
  id?: string
  title: string
  /** One short line, always shown. */
  hint?: React.ReactNode
  /** The full help (examples, edge cases), behind a closed "How it works" disclosure. */
  more?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  return (
    <div
      id={id}
      role="group"
      aria-label={title}
      className={cn('scroll-mt-8 space-y-4 px-6 py-5', className)}
    >
      <div className="space-y-1">
        <h3 className="text-sm font-semibold">{title}</h3>
        {hint && <p className="text-sm text-muted">{hint}</p>}
        {more && <HowItWorks>{more}</HowItWorks>}
      </div>
      {children}
    </div>
  )
}

export function Field({
  label,
  htmlFor,
  hint,
  className,
  children,
}: {
  label: string
  htmlFor?: string
  hint?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  return (
    <div className={cn('space-y-1.5', className)}>
      <Label htmlFor={htmlFor}>{label}</Label>
      {children}
      {hint && <p className="text-xs text-muted">{hint}</p>}
    </div>
  )
}

/** The section list beside the settings, in its own panel (the card surface, beside the section
 * cards, never around them): jumps to a section, marks the one being read. */
export function SettingsNav({ sections }: { sections: [string, string][] }) {
  const active = useScrollSpy(sections.map(([id]) => id))
  return (
    <nav aria-label="Settings sections" className="sticky top-[calc(var(--sticky-top)+2rem)] w-48 shrink-0 self-start">
      <div className="surface rounded-lg border border-line p-2">
        <div className="px-2.5 pt-1 pb-1.5 text-xs font-medium tracking-wider text-muted uppercase">
          Sections
        </div>
        <ul className="space-y-0.5">
          {sections.map(([id, label]) => (
            <li key={id}>
              <a
                href={`#${id}`}
                aria-current={id === active ? 'location' : undefined}
                onClick={(e) => {
                  e.preventDefault()
                  const section = document.getElementById(id)
                  section?.scrollIntoView?.({ behavior: 'smooth' })
                  section?.focus({ preventScroll: true })
                }}
                className={cn(
                  'flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm no-underline transition-colors',
                  id === active
                    ? 'state-on'
                    : 'text-muted hover:bg-active-hover hover:text-fg active:bg-active-press',
                )}
              >
                <span className="min-w-0 flex-1">{label}</span>
                {id === active && <ActiveMark />}
              </a>
            </li>
          ))}
        </ul>
      </div>
    </nav>
  )
}
