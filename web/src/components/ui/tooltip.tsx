// Tooltip (Radix): a hover/focus hint rendered in a portal on the top layer, so a scrolling panel
// or a modal header can never clip it. It flips to the other side when there's no room.
// Uses: radix-ui, src/lib/utils. Used by: NewScanDialog (the "i" tips).
import { Tooltip as TooltipPrimitive } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

export function Tooltip({
  children,
  content,
  side = 'top',
  className,
}: {
  /** The trigger. Must be a single element that can hold a ref and take focus. */
  children: React.ReactElement
  content: React.ReactNode
  side?: 'top' | 'right' | 'bottom' | 'left'
  className?: string
}) {
  return (
    <TooltipPrimitive.Provider delayDuration={150}>
      <TooltipPrimitive.Root>
        <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
        <TooltipPrimitive.Portal>
          <TooltipPrimitive.Content
            side={side}
            sideOffset={8}
            collisionPadding={12}
            className={cn(
              'sf-tooltip z-[100] max-w-64 rounded-lg border border-line bg-raised p-2.5 text-xs leading-snug font-normal text-fg shadow-xl',
              className,
            )}
          >
            {content}
          </TooltipPrimitive.Content>
        </TooltipPrimitive.Portal>
      </TooltipPrimitive.Root>
    </TooltipPrimitive.Provider>
  )
}
