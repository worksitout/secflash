// InfoTip: an "i" button that holds a description so a row can stay one line. The text opens in a
// larger tooltip on hover and on keyboard focus, and a click (or Enter) pins it open until the next
// click, Escape or leaving the button, so it also works without a mouse and on a slow read.
// Uses: radix-ui (Tooltip), lucide-react, lib/utils. Used by: Monitoring > Schedules.
import { Info } from 'lucide-react'
import { Tooltip as TooltipPrimitive } from 'radix-ui'
import { type ReactNode, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

export function InfoTip({
  label,
  children,
  className,
}: {
  /** What the text is about, for the button's name ("About Machine health"). */
  label: string
  children: ReactNode
  className?: string
}) {
  const [open, setOpen] = useState(false)
  const pinned = useRef(false)
  const unpin = () => {
    pinned.current = false
    setOpen(false)
  }
  return (
    <TooltipPrimitive.Provider delayDuration={100}>
      <TooltipPrimitive.Root
        open={open}
        onOpenChange={(next) => (next || !pinned.current) && setOpen(next)}
      >
        <TooltipPrimitive.Trigger asChild>
          <button
            type="button"
            aria-label={`About ${label}`}
            aria-expanded={open}
            onClick={() => {
              pinned.current = !pinned.current
              setOpen(pinned.current)
            }}
            onBlur={unpin}
            className={cn(
              'inline-grid size-6 shrink-0 cursor-pointer place-items-center rounded-full text-muted hover:bg-active-hover hover:text-fg',
              open && 'bg-active-hover text-fg',
              className,
            )}
          >
            <Info className="size-3.5" aria-hidden />
          </button>
        </TooltipPrimitive.Trigger>
        <TooltipPrimitive.Portal>
          <TooltipPrimitive.Content
            side="bottom"
            align="start"
            sideOffset={6}
            collisionPadding={12}
            onEscapeKeyDown={unpin}
            className="sf-tooltip z-[100] max-w-96 rounded-lg border border-line bg-raised px-3.5 py-3 text-body leading-normal font-normal text-fg shadow-(--pop-shadow)"
          >
            {children}
          </TooltipPrimitive.Content>
        </TooltipPrimitive.Portal>
      </TooltipPrimitive.Root>
    </TooltipPrimitive.Provider>
  )
}
