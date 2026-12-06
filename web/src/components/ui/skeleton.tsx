// shadcn/ui Skeleton: grey placeholder shape shown while data loads (never a spinner).
// Uses: src/lib/utils. Used by: src/components/skeletons.tsx and pages.
import * as React from 'react'
import { cn } from '@/lib/utils'

export function Skeleton({ className, ...props }: React.ComponentProps<'div'>) {
  return (
    <div aria-hidden className={cn('animate-pulse rounded-md bg-raised', className)} {...props} />
  )
}
