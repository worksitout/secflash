// Code by folder: what sits in one folder of the app's code (the top first) as blocks sized by the
// source files the newest code scan read there (or by open issues where that isn't stored), the
// smallest merged into one "N smaller folders" block. A block is tinted by its worst open issue,
// rounded and set above the card. The map takes the card's full width and is laid out at the width
// it is shown, so its text keeps its size. Hovering a block firms its outline and shows a list
// button; a click on the block or the button opens the panel at the right of the card with its
// issues (the app's normal issue rows, and a link to the same issues on the Issues page); Close or
// Escape closes it. A name ending in / opens that folder; the trail at the top right leads back.
// Uses: api/hooks-visuals (useCodeFolders), visuals (FolderTile, folderBlocks, SidePanel,
// useWidth, treemap, parts), QueryError, skeletons, react-router, ui/card.
// Used by: visuals/VisualsPage.
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useCodeFolders } from '@/api/hooks-visuals'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { type Block, countsText, mergeSmall, placeBlocks } from './folderBlocks'
import { FolderTile } from './FolderTile'
import { IssueRows, Mark, Nothing, Tip, type TipState } from './parts'
import { SidePanel, usePanel, WithPanel } from './SidePanel'
import { useWidth } from './useWidth'

const H = 470
/** The map's padding left and right (px-9), out of the column's width. */
const PAD_X = 72

/** The trail's steps: "All code", then each folder down to `path`. */
export function trail(path: string): { label: string; path: string }[] {
  const parts = path ? path.split('/') : []
  return [
    { label: 'All code', path: '' },
    ...parts.map((p, i) => ({ label: p, path: parts.slice(0, i + 1).join('/') })),
  ]
}

export function CodeByFolder({ appId }: { appId: number }) {
  const [path, setPath] = useState('')
  const panel = usePanel<string>()
  const [tip, setTip] = useState<TipState | null>(null)
  const [ref, column] = useWidth<HTMLDivElement>()
  const w = column > PAD_X ? column - PAD_X : 1240
  const query = useCodeFolders(appId, path)
  const data = query.data
  const blocks = useMemo(() => mergeSmall(data?.blocks ?? [], data?.size_by ?? 'issues'), [data])
  const placed = useMemo(
    () => placeBlocks(blocks, data?.size_by ?? 'issues', { x: 0, y: 0, w, h: H }),
    [blocks, data?.size_by, w],
  )
  if (query.isLoading) return <CardSkeleton lines={6} />
  if (!data) return <QueryError query={query} what="the folders" />
  const open = (to: string) => {
    setPath(to)
    panel.close()
  }
  const chosen = placed.find((p) => p.block.path === panel.open)?.block ?? null
  const steps = trail(data.path)
  return (
    <Card className="overflow-hidden rounded-xl">
      <div className="flex items-center justify-between gap-4 border-b border-line px-6 py-4">
        <h2 className="font-heading text-heading font-extrabold">Code by folder</h2>
        <nav aria-label="Folder" className="text-body text-muted">
          {steps.map((s, i) =>
            i === steps.length - 1 ? (
              <span key={s.path} className="font-semibold text-fg" aria-current="location">
                {s.label}
              </span>
            ) : (
              <span key={s.path}>
                <button
                  type="button"
                  onClick={() => open(s.path)}
                  className="cursor-pointer text-fg underline underline-offset-4"
                >
                  {s.label}
                </button>
                <span aria-hidden> / </span>
              </span>
            ),
          )}
        </nav>
      </div>
      {placed.length === 0 ? (
        data.has_code ? (
          <Nothing>No open issues in the code</Nothing>
        ) : (
          <Nothing>
            <Link to={`/apps/${appId}/settings`} className="text-fg underline underline-offset-4">
              Link a repo in App settings
            </Link>
          </Nothing>
        )
      ) : (
        <WithPanel
          onClose={panel.close}
          panel={
            chosen && (
              <SidePanel title="Issues in this folder" onClose={panel.close}>
                <FolderIssues appId={appId} block={chosen} />
              </SidePanel>
            )
          }
        >
          <div ref={ref} className="flex min-w-0 flex-col justify-center px-9 py-8">
            <svg
              viewBox={`0 0 ${w} ${H}`}
              role="group"
              aria-label="Code by folder"
              className="block h-auto w-full overflow-visible"
            >
              {placed.map((p) => (
                <FolderTile
                  key={p.block.path}
                  block={p.block}
                  rect={p.rect}
                  picked={chosen?.path === p.block.path}
                  onPick={(from) => panel.show(p.block.path, from)}
                  onOpen={() => open(p.block.path)}
                  onTip={setTip}
                />
              ))}
            </svg>
            <Tip tip={tip} />
          </div>
        </WithPanel>
      )}
      {placed.length > 0 && (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-line px-6 py-3.5 text-meta text-muted">
          <span>
            <Mark color="var(--critical)" />
            Has a critical issue
          </span>
          <span>
            <Mark color="var(--medium)" />
            Medium at most
          </span>
          <span>
            <Mark color="var(--info)" />
            Info only
          </span>
          <span>
            <Mark color="var(--button-line)" />
            None open
          </span>
          <span>Block size: {data.size_by === 'files' ? 'files read' : 'open issues'}</span>
          <span>A name ending in / opens</span>
        </div>
      )}
    </Card>
  )
}

function FolderIssues({ appId, block }: { appId: number; block: Block }) {
  const linkable = (block.kind === 'folder' || block.kind === 'file') && block.issues > 0
  const facts = [
    block.files !== null && block.kind !== 'file'
      ? `${block.files} file${block.files === 1 ? '' : 's'}`
      : null,
    block.issues ? `${block.issues} open issue${block.issues === 1 ? '' : 's'}` : 'No open issues',
  ].filter(Boolean)
  return (
    <div data-folder-issues={block.path}>
      <div className="px-5 pt-1 pb-3">
        <div className="font-mono text-body font-semibold break-all">
          {block.kind === 'merged' ? block.name : block.path}
        </div>
        <div className="text-meta text-muted">{facts.join(' · ')}</div>
        {block.issues > 0 && <div className="mt-1 text-meta text-muted">{countsText(block)}</div>}
      </div>
      {block.finding_ids.length > 0 && (
        <div className="border-t border-line bg-card">
          <IssueRows appId={appId} ids={block.finding_ids} />
        </div>
      )}
      {linkable && (
        <div className="px-5 py-3">
          <Link
            to={`/issues?app=${appId}&from=app&q=${encodeURIComponent(block.path)}`}
            className="text-body text-fg underline underline-offset-4"
          >
            Open these in Issues
          </Link>
        </div>
      )}
    </div>
  )
}
