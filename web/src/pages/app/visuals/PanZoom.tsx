// A canvas that pans and zooms, for a drawing too big to read at the card's width: a dotted
// background, drag to move, the wheel zooms around the pointer, and a control at the bottom right
// with zoom out, the percentage, zoom in and Fit. With the canvas focused, + and - zoom, 0 fits and
// the arrow keys move. It opens fitted to the width with the top in view. A click that ends a drag
// doesn't reach the drawing, so moving the canvas never picks a box.
// Uses: react, lucide-react. Used by: visuals (DataPaths, PathGroup).
import { Minus, Plus } from 'lucide-react'
import {
  type KeyboardEvent,
  type PointerEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react'

const MIN = 0.25
const MAX = 2.5
const PAD = 24
const STEP = 40

export interface View {
  z: number
  x: number
  y: number
}

/** Zoom by `factor` keeping the point (px, py) of the canvas where it is. */
export function zoomAround(v: View, factor: number, px: number, py: number): View {
  const z = Math.max(MIN, Math.min(MAX, v.z * factor))
  return { z, x: px - (px - v.x) * (z / v.z), y: py - (py - v.y) * (z / v.z) }
}

/** The view that fits a drawing's width (never larger than 100%), its top in view; `whole` fits
 * all of it. A canvas with no size yet (not laid out) shows the drawing at 100%. */
export function fitView(
  canvas: { w: number; h: number },
  drawing: { w: number; h: number },
  whole = false,
): View {
  if (canvas.w <= 0 || drawing.w <= 0) return { z: 1, x: 0, y: 0 }
  const byWidth = (canvas.w - 2 * PAD) / drawing.w
  const z = Math.min(1, whole ? Math.min(byWidth, (canvas.h - 2 * PAD) / drawing.h) : byWidth)
  const x = (canvas.w - drawing.w * z) / 2
  const y = whole ? (canvas.h - drawing.h * z) / 2 : PAD / 2
  return { z, x, y }
}

export function PanZoom({
  label,
  width,
  height,
  viewHeight = 640,
  children,
}: {
  /** The canvas's accessible name. */
  label: string
  /** The drawing's own size, in px. */
  width: number
  height: number
  viewHeight?: number
  children: ReactNode
}) {
  const box = useRef<HTMLDivElement>(null)
  const [view, setView] = useState<View>({ z: 1, x: 0, y: 0 })
  const drag = useRef<{ sx: number; sy: number; x: number; y: number; moved: boolean } | null>(null)
  const swallow = useRef(false)

  const size = () => ({ w: box.current?.clientWidth ?? 0, h: box.current?.clientHeight ?? 0 })
  const fit = useCallback(
    (whole: boolean) => setView(fitView(size(), { w: width, h: height }, whole)),
    [width, height],
  )
  useLayoutEffect(() => fit(false), [fit])

  // The wheel needs a listener that may cancel the page's scroll.
  useEffect(() => {
    const el = box.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = el.getBoundingClientRect()
      const f = e.deltaY < 0 ? 1.12 : 1 / 1.12
      setView((v) => zoomAround(v, f, e.clientX - r.left, e.clientY - r.top))
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  const zoomBy = (f: number) => {
    const { w, h } = size()
    setView((v) => zoomAround(v, f, w / 2, h / 2))
  }
  const down = (e: PointerEvent) => {
    if ((e.target as Element).closest('[data-zoom-controls]') || e.button !== 0) return
    drag.current = { sx: e.clientX, sy: e.clientY, x: view.x, y: view.y, moved: false }
  }
  const move = (e: PointerEvent) => {
    const d = drag.current
    if (!d) return
    const dx = e.clientX - d.sx
    const dy = e.clientY - d.sy
    if (!d.moved && Math.hypot(dx, dy) < 4) return
    d.moved = true
    setView((v) => ({ ...v, x: d.x + dx, y: d.y + dy }))
  }
  const up = () => {
    swallow.current = drag.current?.moved ?? false
    drag.current = null
  }
  const key = (e: KeyboardEvent) => {
    if (e.target !== e.currentTarget) return
    const pan: Record<string, [number, number]> = {
      ArrowLeft: [STEP, 0],
      ArrowRight: [-STEP, 0],
      ArrowUp: [0, STEP],
      ArrowDown: [0, -STEP],
    }
    if (e.key === '+' || e.key === '=') zoomBy(1.25)
    else if (e.key === '-' || e.key === '_') zoomBy(0.8)
    else if (e.key === '0') fit(true)
    else if (pan[e.key]) {
      const [dx, dy] = pan[e.key]
      setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }))
    } else return
    e.preventDefault()
  }

  return (
    <div
      ref={box}
      role="group"
      aria-label={label}
      aria-roledescription="canvas"
      tabIndex={0}
      onKeyDown={key}
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={up}
      onPointerLeave={up}
      onClickCapture={(e) => {
        if (swallow.current) {
          e.stopPropagation()
          swallow.current = false
        }
      }}
      className="relative cursor-grab overflow-hidden bg-sidebar outline-none select-none focus-visible:ring-2 focus-visible:ring-focus active:cursor-grabbing"
      style={{
        height: viewHeight,
        backgroundImage: 'radial-gradient(circle, var(--button-line) 1.1px, transparent 1.2px)',
        backgroundSize: '22px 22px',
      }}
    >
      <div
        data-canvas-world
        className="absolute top-0 left-0 origin-top-left"
        style={{
          width,
          height,
          transform: `translate(${view.x}px, ${view.y}px) scale(${view.z})`,
        }}
      >
        {children}
      </div>
      <div
        data-zoom-controls
        className="absolute right-4 bottom-4 flex items-center gap-0.5 rounded-lg border border-line bg-card p-1 shadow-[var(--pop-shadow)]"
      >
        <ZoomButton label="Zoom out" onClick={() => zoomBy(0.8)}>
          <Minus className="size-4" />
        </ZoomButton>
        <span aria-live="polite" className="min-w-13 text-center text-meta text-muted tabular-nums">
          {Math.round(view.z * 100)}%
        </span>
        <ZoomButton label="Zoom in" onClick={() => zoomBy(1.25)}>
          <Plus className="size-4" />
        </ZoomButton>
        <ZoomButton label="Fit" onClick={() => fit(true)}>
          <span className="px-1.5 text-meta font-semibold">Fit</span>
        </ZoomButton>
      </div>
    </div>
  )
}

function ZoomButton({
  label,
  onClick,
  children,
}: {
  label: string
  onClick: () => void
  children: ReactNode
}) {
  return (
    <button
      type="button"
      aria-label={label}
      onClick={onClick}
      className="flex h-8 min-w-8 cursor-pointer items-center justify-center rounded-md text-fg hover:bg-hover"
    >
      {children}
    </button>
  )
}
