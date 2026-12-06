// Small parts the Protections cards and pop-up share: the state mark (plain coloured words with a
// small square, shown only when the state is known), the cost words and the tool's logo (the real
// logo from the logo table, else the Lucide icon of its kind).
// Uses: api/hooks-protections (types), Logo, lib/kinds, lib/utils. Used by: ToolCard, ToolDialog,
// ProtectionsPage.
import type { Tool } from '@/api/hooks-protections'
import { Logo } from '@/components/Logo'
import { KINDS, type KindName } from '@/lib/kinds'
import { cn } from '@/lib/utils'

export type ToolState = NonNullable<Tool['state']>

export const COST: Record<Tool['cost'], string> = {
  free: 'Fully free',
  tier: 'Free plan',
  paid: 'Paid',
}

export const STATE_LABEL: Record<ToolState, string> = {
  on: 'On',
  off: 'Off',
  attention: 'Needs attention',
}

const TONE: Record<ToolState, [string, string]> = {
  on: ['text-ok', 'bg-ok'],
  attention: ['text-medium', 'bg-medium'],
  off: ['text-muted', 'bg-muted'],
}

/** The state in words with a small square. Nothing at all when the state isn't known. */
export function StateMark({
  state,
  label,
  className,
}: {
  state: Tool['state'] | undefined
  label?: string
  className?: string
}) {
  if (!state) return null
  const [text, square] = TONE[state]
  return (
    <span
      data-testid="tool-state"
      data-state={state}
      // The text size stays out of cn(): tailwind-merge would drop the colour beside it.
      className={`text-meta ${cn('inline-flex shrink-0 items-center gap-1.5 font-medium', text, className)}`}
    >
      <span aria-hidden className={cn('size-2 shrink-0', square)} />
      {label || STATE_LABEL[state]}
    </span>
  )
}

export function ToolLogo({ tool, size }: { tool: Tool; size: 'md' | 'lg' }) {
  const kind: KindName = tool.icon in KINDS ? (tool.icon as KindName) : 'firewall'
  return <Logo name={tool.logo || undefined} kind={kind} size={size} />
}
