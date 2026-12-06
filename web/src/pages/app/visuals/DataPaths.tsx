// Data paths: where request data travels through the app's code, from the open code issues that
// carry a data path. A switch at the top left splits them By what it reaches (one wide card per
// kind of call), By kind of data, or All in one (every path on the zoomable canvas); one at the
// right lays them Left to right or Top to bottom (remembered in this browser). By kind of data
// opens first only when most entry points have a kind. A click on a numbered mark, a line or a
// Reaches block opens what to fix at the right of its card; an entry there opens the issue in the
// normal issue panel.
// With no code, no scan or no paths it says so in one line.
// Uses: api/hooks-visuals (useDataPaths), api/hooks (useIssues), visuals (PathGroup, FixList,
// SidePanel, meta, parts, pathsLayout), MapIssueSheet, QueryError, skeletons, ui/card, react-router.
// Used by: visuals/VisualsPage.
import { useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useIssues } from '@/api/hooks'
import { type DataPathsData, useDataPaths } from '@/api/hooks-visuals'
import type { Finding } from '@/api/types'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { MapIssueSheet } from '../MapIssueSheet'
import { FixList, fixEntries } from './FixList'
import { defaultSplit, groupPaths, numberIssues } from './meta'
import { Nothing, Segmented, SeverityLegend, VisualCard } from './parts'
import { GroupDrawing, PathGroupCard, SeverityCounts } from './PathGroup'
import type { PathPick } from './PathsDrawing'
import type { Orient } from './pathsLayout'
import { SidePanel, usePanel, WithPanel } from './SidePanel'

export type Split = 'reach' | 'kind' | 'all'
const VIEW_KEY = 'secflash.visuals.paths'
const SPLITS: [Split, string][] = [
  ['reach', 'By what it reaches'],
  ['kind', 'By kind of data'],
  ['all', 'All in one'],
]
const ORIENTS: [Orient, string][] = [
  ['lr', 'Left to right'],
  ['tb', 'Top to bottom'],
]

function readOrient(): Orient {
  try {
    return localStorage.getItem(VIEW_KEY) === 'tb' ? 'tb' : 'lr'
  } catch {
    return 'lr'
  }
}

function saveOrient(v: Orient): void {
  try {
    localStorage.setItem(VIEW_KEY, v)
  } catch {
    // Storage is off: the choice lasts until the page reloads.
  }
}

/** Every issue behind the paths, loaded once for their fix text (the paths are at most 200). */
function useFindings(appId: number, data: DataPathsData | undefined): Map<number, Finding> {
  const ids = useMemo(() => [...new Set((data?.edges ?? []).map((e) => e.finding_id))], [data])
  const query = useIssues({ app_id: appId, ids, limit: Math.max(1, ids.length) })
  return useMemo(() => {
    const asked = new Set(ids)
    return new Map((query.data?.items ?? []).filter((f) => asked.has(f.id)).map((f) => [f.id, f]))
  }, [query.data, ids])
}

export function DataPaths({ appId }: { appId: number }) {
  const query = useDataPaths(appId)
  const data = query.data
  const [orient, setOrient] = useState<Orient>(readOrient)
  const [split, setSplit] = useState<Split | null>(null)
  const [opened, setOpened] = useState<number | null>(null)
  const from = useRef<HTMLElement | null>(null)
  const findings = useFindings(appId, data?.edges.length ? data : undefined)

  if (query.isLoading) return <CardSkeleton lines={6} />
  if (!data) return <QueryError query={query} what="the data paths" />
  const open = (id: number) => {
    from.current = document.activeElement as HTMLElement | null
    setOpened(id)
  }
  const empty = !data.has_code ? (
    <Nothing>
      <Link to={`/apps/${appId}/settings`} className="text-fg underline underline-offset-4">
        Link a repo in App settings
      </Link>
    </Nothing>
  ) : !data.scanned_at ? (
    <Nothing>No code scan yet</Nothing>
  ) : data.edges.length === 0 ? (
    <Nothing>No data paths in the newest code scan</Nothing>
  ) : null
  if (empty) return <VisualCard title="Data paths">{empty}</VisualCard>

  const by = split ?? defaultSplit(data)
  const pickOrient = (v: Orient) => {
    setOrient(v)
    saveOrient(v)
  }
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4">
        <Segmented label="Split" options={SPLITS} value={by} onChange={setSplit} />
        <Segmented label="Direction" options={ORIENTS} value={orient} onChange={pickOrient} />
      </div>
      {by === 'all' ? (
        <AllInOne data={data} orient={orient} findings={findings} onOpen={open} />
      ) : (
        groupPaths(data, by).map((g) => (
          <PathGroupCard
            key={`${by}-${g.key}`}
            data={data}
            group={g}
            orient={orient}
            findings={findings}
            onOpen={open}
          />
        ))
      )}
      <Card className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-xl px-6 py-3.5 text-meta text-muted">
        <SeverityLegend />
        <span>A numbered mark sits near the dangerous call</span>
        {data.shown < data.total && (
          <span className="ml-auto">
            {data.shown} of {data.total} paths shown, worst first
          </span>
        )}
      </Card>
      {opened !== null && (
        <MapIssueSheet
          findingId={opened}
          onClose={() => setOpened(null)}
          returnFocus={() => from.current}
        />
      )}
    </div>
  )
}

function AllInOne({
  data,
  orient,
  findings,
  onOpen,
}: {
  data: DataPathsData
  orient: Orient
  findings: Map<number, Finding>
  onOpen: (findingId: number) => void
}) {
  const [picked, setPicked] = useState<PathPick | null>(null)
  const panel = usePanel<number>()
  const numbers = useMemo(() => numberIssues(data.edges), [data.edges])
  const pick = (p: PathPick) =>
    setPicked((now) => (now?.kind === p.kind && now.id === p.id ? null : p))
  return (
    <VisualCard
      title={
        <span className="flex items-baseline gap-4">
          Every path
          <span className="font-sans text-body font-normal text-muted">
            {data.entries.length} entry point{data.entries.length === 1 ? '' : 's'},{' '}
            {data.middles.length} file{data.middles.length === 1 ? '' : 's'}
          </span>
        </span>
      }
      controls={<SeverityCounts edges={data.edges} />}
      footer={<span>Drag to move, scroll to zoom</span>}
      bodyClassName="p-0"
    >
      <WithPanel
        onClose={panel.close}
        panel={
          panel.open !== null && (
            <SidePanel title="What to fix" onClose={panel.close}>
              <FixList
                entries={fixEntries(data.edges, numbers)}
                findings={findings}
                onOpen={onOpen}
                marked={panel.open}
              />
            </SidePanel>
          )
        }
      >
        <GroupDrawing
          data={data}
          orient={orient}
          numbers={numbers}
          picked={picked}
          onPick={pick}
          onClear={() => setPicked(null)}
          onShow={panel.show}
          canvas
          label="Data paths: every path"
        />
      </WithPanel>
    </VisualCard>
  )
}
