// EmptyState: what this page will show, plus the one button that fills it. StateNote: the same
// states as a single line (inside a section, under a heading). Both take a tone from the state
// colour map in styles/tokens.css: good (all checks passed: ok-green icon on a faint ok tint),
// neutral (nothing yet: muted, no tint; the default), attention (partial: medium-orange icon),
// error (failed: critical-red icon and words) and info (a hint: info-blue icon). A StateNote with
// `strip` is a thin flat band on the tone's faint tint, for a standing caveat beside what it explains.
// Uses: lucide-react, lib/utils. Used by: every list page and card, QueryError.
import { CircleCheck, CircleX, Info, type LucideIcon, Minus, TriangleAlert } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export type StateTone = 'good' | 'neutral' | 'attention' | 'error' | 'info'

const ICON_COLOUR: Record<StateTone, string> = {
  good: 'text-ok',
  neutral: 'text-muted',
  attention: 'text-medium',
  error: 'text-critical',
  info: 'text-info',
}

const DEFAULT_ICON: Record<StateTone, LucideIcon> = {
  good: CircleCheck,
  neutral: Minus,
  attention: TriangleAlert,
  error: CircleX,
  info: Info,
}

/** The box: a dashed hairline for "nothing yet", a solid faint green tint for "all good". */
const BOX: Record<StateTone, string> = {
  good: 'border border-ok-line bg-ok-surface',
  neutral: 'border border-dashed border-line',
  attention: 'border border-dashed border-line',
  error: 'border border-line',
  info: 'border border-dashed border-line',
}

export function EmptyState({
  icon: Icon,
  title,
  text,
  action,
  tone = 'neutral',
}: {
  icon: LucideIcon
  title: string
  /** Left out where the title says it all. */
  text?: string
  action?: ReactNode
  tone?: StateTone
}) {
  return (
    <div
      data-tone={tone}
      className={cn('flex flex-col items-start gap-3 rounded-lg px-8 py-10', BOX[tone])}
    >
      <Icon className={cn('size-6', ICON_COLOUR[tone])} aria-hidden />
      <h2
        className={cn(
          'font-heading text-lg font-extrabold',
          tone === 'error' && 'text-critical-text',
        )}
      >
        {title}
      </h2>
      {text && <p className="max-w-md text-sm text-muted">{text}</p>}
      {action}
    </div>
  )
}

/** The strip's fill: the tone's faint tint, flat, with no line and no shadow. */
const STRIP: Record<StateTone, string> = {
  good: 'bg-ok-surface',
  neutral: 'bg-chip',
  attention: 'bg-medium-surface',
  error: 'bg-critical-surface',
  info: 'bg-info-surface',
}

/** One line in a state's colours: an icon (the tone's own unless given) and the words. Good gets
 * the faint tint as a small box; the others are plain lines. With `strip` it is a thin flat band
 * on the tone's tint, in small text. */
export function StateNote({
  tone,
  icon,
  strip = false,
  children,
  className,
}: {
  tone: StateTone
  icon?: LucideIcon
  /** A thin tinted band instead of a plain line. */
  strip?: boolean
  children: ReactNode
  className?: string
}) {
  const Icon = icon ?? DEFAULT_ICON[tone]
  return (
    <p
      data-tone={tone}
      data-strip={strip || undefined}
      className={cn(
        'flex items-start gap-2',
        strip ? cn('rounded-md px-3 py-1.5 text-xs', STRIP[tone]) : 'text-sm',
        !strip && tone === 'good' && 'rounded-lg border border-ok-line bg-ok-surface px-3.5 py-2.5',
        tone === 'error'
          ? 'text-critical-text'
          : tone === 'good' || strip
            ? 'text-fg'
            : 'text-muted',
        className,
      )}
    >
      <Icon
        className={cn('shrink-0', strip ? 'mt-px size-3.5' : 'mt-0.5 size-4', ICON_COLOUR[tone])}
        aria-hidden
      />
      <span>{children}</span>
    </p>
  )
}
