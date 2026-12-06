// shadcn/ui ContextMenu (Radix, from the radix-ui package already installed): the right-click
// twin of ui/dropdown-menu with the same surface and item look, so a row's menu reads the same
// from its ⋯ button and from a right-click, the menu key or Shift+F10.
// Uses: radix-ui, src/lib/utils. Used by: RowMenu.
import { ContextMenu as MenuPrimitive } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

export const ContextMenu = MenuPrimitive.Root
export const ContextMenuTrigger = MenuPrimitive.Trigger

export function ContextMenuContent({
  className,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Content>) {
  return (
    <MenuPrimitive.Portal>
      <MenuPrimitive.Content
        className={cn('z-50 min-w-48 pop rounded-lg border border-pop-line p-1', className)}
        {...props}
      />
    </MenuPrimitive.Portal>
  )
}

export function ContextMenuItem({
  className,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Item>) {
  return (
    <MenuPrimitive.Item
      className={cn(
        'flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm outline-none data-[disabled]:pointer-events-none data-[disabled]:opacity-50 data-[highlighted]:bg-pop-hover [&_svg]:size-4',
        className,
      )}
      {...props}
    />
  )
}

export function ContextMenuSeparator({
  className,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Separator>) {
  return <MenuPrimitive.Separator className={cn('my-1 h-px bg-pop-line', className)} {...props} />
}
