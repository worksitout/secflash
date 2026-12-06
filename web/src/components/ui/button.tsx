// shadcn/ui Button: primary is the yellow fill with black text (the one place brand yellow is a
// fill for an action); the rest are flat surfaces. Each has a pressed step and a faded disabled.
// Uses: class-variance-authority, radix-ui Slot, src/lib/utils. Used by: pages and components.
import { cva, type VariantProps } from 'class-variance-authority'
import { Slot } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0 cursor-pointer',
  {
    variants: {
      variant: {
        default: 'bg-brand text-brand-ink hover:brightness-95 active:brightness-90',
        secondary:
          'bg-button text-fg border border-button-line shadow-[var(--active-edge)] hover:border-muted hover:bg-hover active:bg-active-press',
        ghost: 'text-fg hover:bg-raised active:bg-active-press',
        destructive:
          'bg-raised text-critical border border-line hover:border-critical hover:bg-hover',
      },
      size: { default: 'h-9 px-4', sm: 'h-8 px-3 text-xs', icon: 'size-9' },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)

export interface ButtonProps
  extends React.ComponentProps<'button'>, VariantProps<typeof buttonVariants> {
  asChild?: boolean
}

export function Button({ className, variant, size, asChild, ...props }: ButtonProps) {
  const Comp = asChild ? Slot.Root : 'button'
  return <Comp className={cn(buttonVariants({ variant, size }), className)} {...props} />
}
