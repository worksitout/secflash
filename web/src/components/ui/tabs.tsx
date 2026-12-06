// shadcn/ui Tabs (Radix): the active tab is the shared calm "on" look (state-on in index.css:
// raised neutral fill, 1px inner edge, semibold); off tabs hover and press with quieter fills.
// Uses: radix-ui, src/lib/utils. Used by: Settings page.
import { Tabs as TabsPrimitive } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

export const Tabs = TabsPrimitive.Root

export function TabsList({ className, ...props }: React.ComponentProps<typeof TabsPrimitive.List>) {
  return (
    <TabsPrimitive.List
      className={cn('mb-5 flex gap-1 border-b border-line pb-3', className)}
      {...props}
    />
  )
}

export function TabsTrigger({
  className,
  ...props
}: React.ComponentProps<typeof TabsPrimitive.Trigger>) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        'cursor-pointer rounded-md px-3 py-1.5 text-sm font-medium text-muted transition-colors hover:bg-active-hover hover:text-fg active:bg-active-press disabled:pointer-events-none disabled:opacity-50 data-[state=active]:state-on',
        className,
      )}
      {...props}
    />
  )
}

export const TabsContent = TabsPrimitive.Content
