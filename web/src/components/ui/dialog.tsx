// shadcn/ui Dialog (Radix): a flat modal with a solid dim backdrop (no blur). The backdrop fades
// and the panel eases up on open/close (keyframes in index.css, .sf-dialog-*). Radix keeps the
// panel mounted through the closing animation, so callers must not unmount it on the same tick.
// The close X sits in the top-right corner and DialogTitle keeps clear of it; a pop-up with its
// own header row passes `hideClose` and puts DialogCloseButton in that row, so nothing covers it.
// DialogFrame is that layout ready-made for long content: at most 85% of the window tall, title
// row and buttons fixed, the middle scrolls, and a click outside doesn't close it.
// Uses: radix-ui, lucide-react, src/lib/utils. Used by: every pop-up (confirmations, New scan,
// Integrations, MCP, Add app).
import { X } from 'lucide-react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

export const Dialog = DialogPrimitive.Root
export const DialogTrigger = DialogPrimitive.Trigger
export const DialogClose = DialogPrimitive.Close

/** The close X. In the corner by default; a pop-up with a header row puts it in that row, in the
 * flow, so the row's content can never sit on top of it. */
export function DialogCloseButton({ className }: { className?: string }) {
  return (
    <DialogPrimitive.Close
      aria-label="Close"
      className={cn(
        'grid size-7 shrink-0 cursor-pointer place-items-center rounded-md text-muted hover:bg-hover hover:text-fg',
        className,
      )}
    >
      <X className="size-4" aria-hidden />
    </DialogPrimitive.Close>
  )
}

export function DialogContent({
  className,
  children,
  hideClose,
  stayOnOutside,
  ...props
}: React.ComponentProps<typeof DialogPrimitive.Content> & {
  /** Leave out the corner X: the pop-up puts DialogCloseButton in its own header row. */
  hideClose?: boolean
  /** A click outside doesn't close it; the X, the pop-up's own buttons and Escape still do. */
  stayOnOutside?: boolean
}) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="sf-dialog-overlay fixed inset-0 z-50 bg-overlay" />
      <DialogPrimitive.Content
        className={cn(
          'sf-dialog-content fixed left-1/2 top-1/2 z-50 w-full max-w-md -translate-x-1/2 -translate-y-1/2 surface rounded-xl border border-line p-6',
          className,
        )}
        onInteractOutside={stayOnOutside ? (e) => e.preventDefault() : undefined}
        {...props}
      >
        {children}
        {!hideClose && <DialogCloseButton className="absolute top-2.5 right-2.5 z-10" />}
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

/** A pop-up for long content: never taller than 85% of the window, the title row with the X
 * fixed at the top, `footer` (the action buttons) fixed at the bottom, and only the middle
 * scrolls. A click outside doesn't close it, so a long form isn't lost by a slip. */
export function DialogFrame({
  title,
  footer,
  className,
  children,
}: {
  title: React.ReactNode
  footer?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  return (
    <DialogContent
      hideClose
      stayOnOutside
      className={cn('flex max-h-[85vh] flex-col overflow-hidden p-0', className)}
    >
      <header className="flex shrink-0 items-center gap-3 border-b border-line py-3.5 pr-4 pl-6">
        <DialogTitle className="min-w-0 flex-1 pr-0">{title}</DialogTitle>
        <DialogCloseButton />
      </header>
      <div data-dialog-body className="min-h-0 flex-1 overflow-y-auto px-6 py-5">
        {children}
      </div>
      {footer && (
        <footer className="flex shrink-0 items-center gap-2 border-t border-line px-6 py-3.5">
          {footer}
        </footer>
      )}
    </DialogContent>
  )
}

export function DialogTitle({
  className,
  ...props
}: React.ComponentProps<typeof DialogPrimitive.Title>) {
  return (
    <DialogPrimitive.Title
      // pr-8 keeps a long title clear of the corner X.
      className={cn('pr-8 font-heading text-lg font-extrabold', className)}
      {...props}
    />
  )
}

export function DialogDescription({
  className,
  ...props
}: React.ComponentProps<typeof DialogPrimitive.Description>) {
  return (
    <DialogPrimitive.Description className={cn('mt-1 text-sm text-muted', className)} {...props} />
  )
}
