// A column map's legend: what each dot colour and each line style means, as one quiet row of
// small muted labels.
// Uses: components/maps (MapBox's dot colours, MapEdges' line looks, types), lib/utils. Used by: pages that draw a map.
import { cn } from '@/lib/utils'
import { TONE_DOT } from './MapBox'
import { LINE_DASH, LINE_TONE, LINE_WIDTH } from './MapEdges'
import type { MapLineStyle, MapLineTone, MapTone } from './types'

export type MapLegendItem =
  { label: string; tone: MapTone } | { label: string; line: MapLineStyle; lineTone?: MapLineTone }

export function MapLegend({ items, className }: { items: MapLegendItem[]; className?: string }) {
  return (
    <ul
      aria-label="Legend"
      className={cn('flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-muted', className)}
    >
      {items.map((item) => (
        <li key={item.label} className="inline-flex items-center gap-2">
          {'tone' in item ? (
            <span className={cn('inline-block size-2 rounded-full', TONE_DOT[item.tone])} />
          ) : (
            <svg aria-hidden width="26" height="6" viewBox="0 0 26 6" className="fill-none">
              <path
                d="M1 3H25"
                strokeWidth={LINE_WIDTH[item.line]}
                strokeDasharray={LINE_DASH[item.line]}
                strokeLinecap="round"
                className={item.lineTone ? LINE_TONE[item.lineTone] : 'stroke-muted'}
              />
            </svg>
          )}
          {item.label}
        </li>
      ))}
    </ul>
  )
}
