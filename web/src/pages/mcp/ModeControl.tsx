// ModeControl: the three choices for one MCP tool, Allow (Check), Ask first (Hand) and Block (Ban),
// as a compact segmented radio group of icon buttons. The chosen one is filled; hovering or
// focusing a button shows a small plain tooltip with its meaning. Arrow keys move the choice, as
// in any radio group. ModeMark is the same icon, read-only, for the preset reference table, in the
// neutral solid-label look (raised fill, hairline, square corners).
// Uses: lucide-react, ui/tooltip, hooks-mcp (McpMode), src/lib/utils.
// Used by: ToolPermissions, McpPage (tool table).
import { Ban, Check, Hand, type LucideIcon } from 'lucide-react'
import { useRef, type KeyboardEvent } from 'react'
import type { McpMode } from '@/api/hooks-mcp'
import { Tooltip } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

export const MODES: { mode: McpMode; label: string; tip: string; Icon: LucideIcon }[] = [
  { mode: 'allow', label: 'Allow', tip: 'Allow: runs right away', Icon: Check },
  { mode: 'ask', label: 'Ask first', tip: 'Ask first: waits for your OK in SecFlash', Icon: Hand },
  { mode: 'block', label: 'Block', tip: 'Block: never', Icon: Ban },
]

const TIP = 'max-w-none px-2 py-1 whitespace-nowrap'

export function ModeControl({
  value,
  onChange,
  label,
  canAsk = true,
}: {
  /** null when nothing is chosen (a group whose tools differ). */
  value: McpMode | null
  onChange: (mode: McpMode) => void
  /** What the choice is for, e.g. the tool name; the group is named "<label> permission". */
  label: string
  /** false: Ask first isn't offered for this tool (it stays visible, greyed). */
  canAsk?: boolean
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const usable = MODES.map((m) => m.mode !== 'ask' || canAsk)
  // The one button in the tab order: the chosen one, else the first usable.
  const tabStop = value ? MODES.findIndex((m) => m.mode === value) : 0

  const move = (e: KeyboardEvent, from: number) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    let i = from
    do i = (i + step + MODES.length) % MODES.length
    while (!usable[i])
    refs.current[i]?.focus()
    onChange(MODES[i].mode)
  }

  return (
    <div
      role="radiogroup"
      aria-label={`${label} permission`}
      className="inline-flex shrink-0 items-center gap-0.5 rounded-md border border-line bg-raised p-0.5"
    >
      {MODES.map((m, i) => {
        const on = value === m.mode
        const off = !usable[i]
        return (
          <Tooltip
            key={m.mode}
            content={off ? 'Ask first: not for this tool' : m.tip}
            className={TIP}
          >
            <button
              ref={(el) => {
                refs.current[i] = el
              }}
              type="button"
              role="radio"
              aria-checked={on}
              aria-label={m.label}
              aria-disabled={off || undefined}
              tabIndex={i === tabStop ? 0 : -1}
              onClick={() => !off && onChange(m.mode)}
              onKeyDown={(e) => move(e, i)}
              className={cn(
                'inline-flex size-7 cursor-pointer items-center justify-center rounded-sm transition-colors',
                on ? 'bg-fg text-page' : 'text-muted hover:bg-hover hover:text-fg',
                off && 'cursor-not-allowed opacity-40 hover:bg-transparent hover:text-muted',
              )}
            >
              <m.Icon className="size-3.5" strokeWidth={on ? 2.5 : 2} aria-hidden />
            </button>
          </Tooltip>
        )
      })}
    </div>
  )
}

/** One mode as its icon, read-only (the preset table): Block is quiet, the others stand out. */
export function ModeMark({ mode, context }: { mode: McpMode; context: string }) {
  const m = MODES.find((x) => x.mode === mode) ?? MODES[2]
  return (
    <Tooltip content={m.tip} className={TIP}>
      <span
        role="img"
        aria-label={`${context}: ${m.label}`}
        className={cn(
          'inline-flex size-6 items-center justify-center rounded-label border',
          mode === 'block' ? 'border-transparent text-muted' : 'border-line bg-raised text-fg',
        )}
      >
        <m.Icon className="size-3.5" aria-hidden />
      </span>
    </Tooltip>
  )
}
