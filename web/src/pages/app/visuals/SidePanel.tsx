// The panel that opens at the right of a drawing, inside its card, when something in the drawing
// is clicked, and closes again. Closed, the drawing has the card's full width; open, the drawing's
// column narrows to make room (the width change is animated unless reduced motion is asked for).
// The card's height is decided by the drawing, never by the list: the panel is laid over its grid
// cell (absolute, so it adds no height), its head stays at the top and the list under it scrolls
// inside the panel. An open card is at least PANEL_MIN_HEIGHT tall; a shorter drawing is centred
// in its column. The panel has a Close button; Escape closes it too while focus is in the card,
// and closing gives the focus back to what opened it. usePanel keeps what is open.
// Uses: react, lucide-react. Used by: visuals (PathGroup, DataPaths, CodeByFolder).
import { X } from 'lucide-react'
import { type KeyboardEvent, type ReactNode, useCallback, useRef, useState } from 'react'

export const PANEL_WIDTH = 460
/** The least height of an open card (px): room for two or three issues. */
export const PANEL_MIN_HEIGHT = 360

/** What the panel shows (null: closed), and the element to give the focus back to. */
export function usePanel<T>() {
  const [open, setOpen] = useState<T | null>(null)
  const from = useRef<Element | null>(null)
  const show = useCallback((value: T, opener?: Element | null) => {
    if (opener) from.current = opener
    setOpen(value)
  }, [])
  const close = useCallback(() => {
    setOpen(null)
    const el = from.current as (Element & { focus?: () => void }) | null
    el?.focus?.()
  }, [])
  return { open, show, close }
}

/** The drawing's column and, when open, the panel beside it. */
export function WithPanel({
  panel,
  onClose,
  children,
}: {
  /** The open panel, or null. */
  panel: ReactNode
  onClose: () => void
  children: ReactNode
}) {
  const key = (e: KeyboardEvent) => {
    if (e.key === 'Escape' && panel) {
      e.stopPropagation()
      onClose()
    }
  }
  return (
    <div
      onKeyDown={key}
      className="grid motion-safe:transition-[grid-template-columns] motion-safe:duration-200 motion-safe:ease-out"
      style={{
        gridTemplateColumns: `minmax(0, 1fr) ${panel ? PANEL_WIDTH : 0}px`,
        minHeight: panel ? PANEL_MIN_HEIGHT : undefined,
      }}
    >
      {children}
      <div data-panel-cell className="relative min-w-0 overflow-hidden">
        {panel}
      </div>
    </div>
  )
}

export function SidePanel({
  title,
  onClose,
  children,
}: {
  title: string
  onClose: () => void
  children: ReactNode
}) {
  return (
    <aside
      aria-label={title}
      className="absolute inset-y-0 left-0 flex min-w-0 flex-col border-l border-line bg-sidebar"
      style={{ width: PANEL_WIDTH }}
    >
      <div className="flex shrink-0 items-center justify-between pt-3 pr-3 pb-1.5 pl-5">
        <h3 className="text-body font-semibold">{title}</h3>
        <button
          type="button"
          aria-label="Close"
          onClick={onClose}
          className="flex size-9 cursor-pointer items-center justify-center rounded-md text-muted hover:bg-hover hover:text-fg"
        >
          <X className="size-4" />
        </button>
      </div>
      <div data-panel-list className="min-h-0 flex-1 overflow-y-auto">
        {children}
      </div>
    </aside>
  )
}
