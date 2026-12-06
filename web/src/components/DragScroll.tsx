// DragScroll: a sideways scroll area for something wider than the page. It has one scrollbar, its
// own, at the bottom, and it can be dragged: click and hold, then move, with the grab cursor. A press that didn't move is still a click, so buttons inside keep
// working; a drag swallows the click that would follow it. Keyboard (the area takes focus) and
// wheel scrolling are the browser's own.
// Uses: React, lib/utils. Used by: pages/monitoring/CoverageMap.
import { type ReactNode, useEffect, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

/** How far the pointer must move before a press counts as a drag, in px. */
const SLOP = 5

export function DragScroll({
  label,
  className,
  children,
}: {
  /** The area's accessible name. */
  label: string
  className?: string
  children: ReactNode
}) {
  const area = useRef<HTMLDivElement>(null)
  const [wide, setWide] = useState(false)
  const [dragging, setDragging] = useState(false)
  const press = useRef<{ x: number; left: number; moved: boolean } | null>(null)

  // The grab cursor shows only when there is something to drag to.
  useEffect(() => {
    const el = area.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const measure = () => setWide(el.scrollWidth > el.clientWidth)
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    if (el.firstElementChild) ro.observe(el.firstElementChild)
    measure()
    return () => ro.disconnect()
  }, [])

  return (
    <div className={className}>
      <div
        ref={area}
        role="region"
        aria-label={label}
        tabIndex={0}
        onPointerDown={(e) => {
          if (e.button !== 0 || e.pointerType !== 'mouse') return
          press.current = { x: e.clientX, left: e.currentTarget.scrollLeft, moved: false }
        }}
        onPointerMove={(e) => {
          const p = press.current
          if (!p) return
          const dx = e.clientX - p.x
          if (!p.moved && Math.abs(dx) < SLOP) return
          if (!p.moved) {
            p.moved = true
            setDragging(true)
            e.currentTarget.setPointerCapture(e.pointerId)
          }
          e.currentTarget.scrollLeft = p.left - dx
        }}
        onPointerUp={() => {
          // A drag keeps its press until the click it causes has been swallowed below; if no
          // click follows (released somewhere else), it is dropped right after.
          const p = press.current
          if (p?.moved) setTimeout(() => press.current === p && (press.current = null), 0)
          else press.current = null
          setDragging(false)
        }}
        onPointerCancel={() => {
          press.current = null
          setDragging(false)
        }}
        onClickCapture={(e) => {
          if (!press.current?.moved) return
          press.current = null
          e.preventDefault()
          e.stopPropagation()
        }}
        className={cn(
          'relative overflow-x-auto pb-1.5 focus-visible:outline-2 focus-visible:outline-focus',
          wide && (dragging ? 'cursor-grabbing select-none' : 'cursor-grab'),
        )}
      >
        {children}
      </div>
    </div>
  )
}
