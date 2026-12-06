// shadcn/ui Input and Textarea styled with the tokens (their own --field fill and firmer border,
// shared with the dropdown, ui/select, so a dropdown reads as a picker and never like a chip tab).
// The search box is ui/search (SearchInput). Uses: src/lib/utils. Used by: forms and filter rows
// on every page.
import * as React from 'react'
import { cn } from '@/lib/utils'

// sf-field: the calm focus look in index.css (teal border, ring and faint fill; no thick outline).
const field =
  'sf-field w-full rounded-md border border-field-line bg-field px-3 text-sm text-fg placeholder:text-muted enabled:hover:border-muted disabled:opacity-50'

export function Input({ className, ...props }: React.ComponentProps<'input'>) {
  return <input className={cn(field, 'h-9', className)} {...props} />
}

export function Textarea({ className, ...props }: React.ComponentProps<'textarea'>) {
  return <textarea className={cn(field, 'py-2', className)} {...props} />
}

export function Label({ className, ...props }: React.ComponentProps<'label'>) {
  return <label className={cn('block text-xs font-medium text-muted', className)} {...props} />
}
