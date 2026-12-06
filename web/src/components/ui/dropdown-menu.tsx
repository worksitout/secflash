// shadcn/ui DropdownMenu (Radix), reduced to what the sidebar menus and filter menus need. A
// `current` item (the picked project) takes the shared calm "on" look (state-on); disabled items
// fade. A checkbox item (a filter value) shows a square box that is ticked while it is on.
// Uses: radix-ui, lucide-react, src/lib/utils. Used by: UserMenu, ProjectSwitcher, PromptFilterBar.
import { Check } from 'lucide-react'
import { DropdownMenu as MenuPrimitive } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

export const DropdownMenu = MenuPrimitive.Root
export const DropdownMenuTrigger = MenuPrimitive.Trigger

export function DropdownMenuContent({
  className,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Content>) {
  return (
    <MenuPrimitive.Portal>
      <MenuPrimitive.Content
        sideOffset={6}
        className={cn('z-50 min-w-48 pop rounded-lg border border-pop-line p-1', className)}
        {...props}
      />
    </MenuPrimitive.Portal>
  )
}

export function DropdownMenuItem({
  className,
  current,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Item> & { current?: boolean }) {
  return (
    <MenuPrimitive.Item
      aria-current={current || undefined}
      className={cn(
        'flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm outline-none data-[disabled]:pointer-events-none data-[disabled]:opacity-50 data-[highlighted]:bg-pop-hover [&_svg]:size-4',
        current && 'state-on data-[highlighted]:bg-active',
        className,
      )}
      {...props}
    />
  )
}

export function DropdownMenuLabel({
  className,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Label>) {
  return (
    <MenuPrimitive.Label className={cn('px-2 py-1.5 text-xs text-muted', className)} {...props} />
  )
}

export function DropdownMenuSeparator({
  className,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.Separator>) {
  return <MenuPrimitive.Separator className={cn('my-1 h-px bg-pop-line', className)} {...props} />
}

export function DropdownMenuCheckboxItem({
  className,
  children,
  ...props
}: React.ComponentProps<typeof MenuPrimitive.CheckboxItem>) {
  return (
    <MenuPrimitive.CheckboxItem
      className={cn(
        'group flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm outline-none data-[disabled]:pointer-events-none data-[disabled]:text-muted data-[highlighted]:bg-pop-hover',
        className,
      )}
      {...props}
    >
      <span
        aria-hidden
        className="grid size-3.5 shrink-0 place-items-center rounded-sm border border-field-line group-data-[state=checked]:border-fg group-data-[state=checked]:bg-fg group-data-[state=checked]:text-page"
      >
        <MenuPrimitive.ItemIndicator>
          <Check className="size-3" strokeWidth={3} />
        </MenuPrimitive.ItemIndicator>
      </span>
      {children}
    </MenuPrimitive.CheckboxItem>
  )
}
