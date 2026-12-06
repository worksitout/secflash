// One group of Data paths in its own wide card (one kind of dangerous call, or one kind of data):
// the header names it with an icon chip and counts its issues per severity in their colours, and
// the drawing takes the card's full width. A click on a numbered mark, a line or a Reaches block
// opens what to fix at the right (the drawing's column narrows), with that issue marked; Close or
// Escape closes it. The drawing is laid out at the width it is shown, so its text keeps its size;
// a stage with more than 8 boxes, or a left-to-right drawing too narrow to read, goes on the
// zoomable canvas instead. Also the severity counts the page shares.
// Uses: api (types), visuals (PathsDrawing, PanZoom, FixList, SidePanel, useWidth, meta, parts,
// pathsLayout), ui/card. Used by: visuals/DataPaths.
import { useMemo, useState } from 'react'
import type { DataPathsData } from '@/api/hooks-visuals'
import type { Finding } from '@/api/types'
import { Card } from '@/components/ui/card'
import { FixList, fixEntries } from './FixList'
import { faint, numberIssues, type PathGroup as Group, severityCounts, subset } from './meta'
import { PanZoom } from './PanZoom'
import { Mark, SEV, SEVERITIES } from './parts'
import { type PathPick, PathsDrawing } from './PathsDrawing'
import { canvasWidth, drawingSize, layoutPaths, type Orient } from './pathsLayout'
import { SidePanel, usePanel, WithPanel } from './SidePanel'
import { useWidth } from './useWidth'

/** The drawing's padding left and right (px-9), out of the column's width. */
const PAD_X = 72

export function SeverityCounts({ edges }: { edges: Group['edges'] }) {
  const counts = severityCounts(edges)
  return (
    <span className="flex items-center gap-4 text-body font-semibold">
      {SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
        <span key={s} className={SEV[s].text}>
          <Mark color={SEV[s].color} />
          {counts[s]} {SEV[s].label.toLowerCase()}
        </span>
      ))}
    </span>
  )
}

/** A drawing in a column of its card: at the column's width, or on the canvas. */
export function GroupDrawing({
  data,
  orient,
  numbers,
  picked,
  onPick,
  onClear,
  onShow,
  canvas = false,
  label,
}: {
  data: DataPathsData
  orient: Orient
  numbers: Map<number, number>
  picked: PathPick | null
  onPick: (p: PathPick) => void
  onClear: () => void
  onShow: (findingId: number, from: Element) => void
  /** Always on the canvas (All in one). */
  canvas?: boolean
  label: string
}) {
  // The column is measured without padding, so the choice of canvas can't change the measure.
  const [ref, column] = useWidth<HTMLDivElement>()
  const size = drawingSize(data, orient, column ? column - PAD_X : 0)
  const onCanvas = canvas || size.canvas
  const width = onCanvas ? canvasWidth(data, orient) : size.width
  const height = useMemo(() => layoutPaths(data, orient, width).height, [data, orient, width])
  const drawing = (
    <PathsDrawing
      data={data}
      orient={orient}
      width={width}
      numbers={numbers}
      picked={picked}
      onPick={onPick}
      onClear={onClear}
      onShow={onShow}
      natural={onCanvas}
      label={label}
    />
  )
  return (
    <div ref={ref} className="flex min-w-0 flex-col justify-center">
      {onCanvas ? (
        <PanZoom label={`${label}, canvas`} width={width} height={height}>
          {drawing}
        </PanZoom>
      ) : (
        <div className="px-9 py-8">{drawing}</div>
      )}
    </div>
  )
}

export function PathGroupCard({
  data,
  group,
  orient,
  findings,
  onOpen,
}: {
  data: DataPathsData
  group: Group
  orient: Orient
  findings: Map<number, Finding>
  onOpen: (findingId: number) => void
}) {
  const [picked, setPicked] = useState<PathPick | null>(null)
  const panel = usePanel<number>()
  const part = useMemo(() => subset(data, group.edges), [data, group.edges])
  const numbers = useMemo(() => numberIssues(group.edges), [group.edges])
  const Icon = group.icon
  const pick = (p: PathPick) =>
    setPicked((now) => (now?.kind === p.kind && now.id === p.id ? null : p))
  const paths = group.edges.length
  return (
    <Card className="overflow-hidden rounded-xl" data-path-group={group.key}>
      <div className="flex items-center justify-between gap-4 border-b border-line px-6 py-4">
        <div className="flex items-center gap-3.5">
          <span
            aria-hidden
            className="flex size-11 shrink-0 items-center justify-center rounded-lg"
            style={{ background: faint(group.color), color: group.color }}
          >
            <Icon className="size-5" />
          </span>
          <div>
            <h3 className="font-heading text-heading font-extrabold">{group.label}</h3>
            <div className="text-meta text-muted">
              {paths} path{paths === 1 ? '' : 's'}
            </div>
          </div>
        </div>
        <SeverityCounts edges={group.edges} />
      </div>
      <WithPanel
        onClose={panel.close}
        panel={
          panel.open !== null && (
            <SidePanel title="What to fix" onClose={panel.close}>
              <FixList
                entries={fixEntries(group.edges, numbers)}
                findings={findings}
                onOpen={onOpen}
                marked={panel.open}
              />
            </SidePanel>
          )
        }
      >
        <GroupDrawing
          data={part}
          orient={orient}
          numbers={numbers}
          picked={picked}
          onPick={pick}
          onClear={() => setPicked(null)}
          onShow={panel.show}
          label={`Data paths: ${group.label}`}
        />
      </WithPanel>
    </Card>
  )
}
