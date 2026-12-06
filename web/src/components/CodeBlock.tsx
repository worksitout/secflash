// CodeBlock (mono text with a Copy button) and CopyButton, used for fixes, links and recovery codes.
// Copy sits in the block's top-right corner with the text flowing around it. A block on the page
// itself (not inside a card) can take the card surface (`surface="card"`), so it doesn't look
// see-through against the page.
// Uses: lucide-react, sonner, ui/button, lib/utils. Used by: Issue page, Settings, auth pages, Agent prompts.
import { Check, Copy, type LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

export function CopyButton({
  text,
  label = 'Copy',
  ariaLabel,
  variant = 'secondary',
  icon: Icon = Copy,
}: {
  text: string
  label?: string
  /** A fuller accessible name, when the button's word alone doesn't say what it copies. */
  ariaLabel?: string
  /** default: the yellow primary, for the one main copy on a screen. */
  variant?: 'default' | 'secondary'
  icon?: LucideIcon
}) {
  const [done, setDone] = useState(false)
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      setDone(true)
      setTimeout(() => setDone(false), 1500)
    } catch {
      toast.error('Could not copy, select the text instead')
    }
  }
  return (
    <Button variant={variant} size="sm" onClick={copy} type="button" aria-label={ariaLabel}>
      {done ? <Check /> : <Icon />}
      {done ? 'Copied' : label}
    </Button>
  )
}

export function CodeBlock({
  text,
  surface = 'raised',
}: {
  text: string
  surface?: 'raised' | 'card'
}) {
  return (
    <div
      className={cn(
        'flow-root rounded-md border border-line',
        surface === 'card' ? 'bg-card' : 'bg-raised',
      )}
    >
      {/* Copy sits in the top-right corner and the text flows around it, so no bar of its own.
          The pre stays out of a new formatting context (no overflow), or it couldn't flow. */}
      <pre className="whitespace-pre-wrap p-4 font-mono text-[0.8125rem] leading-relaxed [overflow-wrap:anywhere]">
        <span className="float-right -mt-1.5 -mr-1.5 mb-1 ml-4 font-sans">
          <CopyButton text={text} />
        </span>
        <code>{text}</code>
      </pre>
    </div>
  )
}
