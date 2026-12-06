// VisualsPage (/apps/:id/visuals): the app's drawings in one place. A row of pick buttons across
// the top (icon and name; the picked one sits raised like a card), then the picked visual at the
// page's full width: Data paths, Code by folder, Open issues over time or Code read (files read
// per language). The pick lives in ?v=,
// so a link opens the same view. After the buttons, quiet links to the maps that live in
// Inventory (Surface map, Data map).
// Uses: react-router, lucide-react, PageHeader, AppLayout (useAppContext), lib/appPages,
// AppAddress (appLabel), visuals (DataPaths, CodeByFolder, OpenIssuesChart, CodeRead).
// Used by: src/App.tsx routes.
import { ChartColumnStacked, FileCode, LayoutGrid, type LucideIcon, Route } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { appLabel } from '@/components/AppAddress'
import { PageHeader } from '@/components/PageHeader'
import { surfaceMapPath } from '@/lib/appPages'
import { cn } from '@/lib/utils'
import { useAppContext } from '../AppLayout'
import { CodeByFolder } from './CodeByFolder'
import { CodeRead } from './CodeRead'
import { DataPaths } from './DataPaths'
import { OpenIssuesChart } from './OpenIssuesChart'

export type VisualId = 'paths' | 'folders' | 'issues' | 'languages'

export const VISUALS: [VisualId, string, LucideIcon][] = [
  ['paths', 'Data paths', Route],
  ['folders', 'Code by folder', LayoutGrid],
  ['issues', 'Open issues over time', ChartColumnStacked],
  ['languages', 'Code read', FileCode],
]

export const visualOf = (asked: string | null): VisualId =>
  VISUALS.find(([id]) => id === asked)?.[0] ?? 'paths'

export default function VisualsPage() {
  const app = useAppContext()
  const [params, setParams] = useSearchParams()
  const picked = visualOf(params.get('v'))
  const choose = (v: VisualId) => {
    const next = new URLSearchParams(params)
    next.set('v', v)
    setParams(next, { replace: true })
  }
  return (
    <div>
      <PageHeader title="Visuals" subtitle={appLabel(app)} />
      <div className="mb-5 flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Visual" className="flex flex-wrap gap-2">
          {VISUALS.map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              aria-pressed={id === picked}
              onClick={() => choose(id)}
              className={cn(
                'inline-flex cursor-pointer items-center gap-2.5 rounded-lg border px-3.5 py-2 text-body font-medium transition-colors',
                id === picked
                  ? 'surface border-line text-fg'
                  : 'border-transparent text-muted hover:bg-hover hover:text-fg',
              )}
            >
              <Icon className="size-4" aria-hidden />
              {label}
            </button>
          ))}
        </div>
        <nav
          aria-label="Maps in Inventory"
          className="ml-auto flex items-center gap-4 text-meta text-muted"
        >
          <Link to={surfaceMapPath(app.id)} className="hover:text-fg hover:underline">
            Surface map
          </Link>
          <Link
            to={`/apps/${app.id}/inventory?tab=third-parties&view=map`}
            className="hover:text-fg hover:underline"
          >
            Data map
          </Link>
        </nav>
      </div>
      {picked === 'paths' && <DataPaths appId={app.id} />}
      {picked === 'folders' && <CodeByFolder appId={app.id} />}
      {picked === 'issues' && <OpenIssuesChart appId={app.id} />}
      {picked === 'languages' && <CodeRead appId={app.id} />}
    </div>
  )
}
