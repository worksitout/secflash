// PagesCard (App settings): pick which pages are scanned (the key pages). Find pages reads the
// app's sitemap and home-page links; every found page shows as a row with a checkbox, ticked =
// scanned. A page that isn't found can be added by path. At most 20, because speed tests spend
// Google PageSpeed quota per page. A block of App settings → Scanning.
// Uses: lib/unsaved, hooks (useUpdateApp, useDiscover), settingsLayout, ui/*, lucide-react.
// Used by: AppSettingsPage.
import { Loader2, Plus, Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import { useDiscover, useUpdateApp } from '@/api/hooks'
import type { App } from '@/api/types'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { SettingsBlock } from './settingsLayout'

export const MAX_PAGES = 20

const SOURCE_LABEL: Record<string, string> = { sitemap: 'sitemap', links: 'linked' }

/** The path of a key page URL on this app ("/" for the origin itself). */
function pathOf(appUrl: string, url: string): string {
  const rest = url.startsWith(appUrl) ? url.slice(appUrl.length) : url
  return rest.startsWith('/') ? rest : `/${rest}`
}

/** A typed path or full URL on this app, as a path; null if it's on another site. */
export function toPath(appUrl: string, raw: string): string | null {
  const v = raw.trim()
  if (!v) return null
  if (/^https?:\/\//i.test(v)) {
    if (v !== appUrl && !v.startsWith(`${appUrl}/`)) return null
    return pathOf(appUrl, v)
  }
  return v.startsWith('/') ? v : `/${v}`
}

export function PagesCard({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const discover = useDiscover(app.id)
  const base = app.url ?? '' // App settings shows this card only for an app with a website
  const saved = useMemo(() => app.pages.map((p) => pathOf(base, p.url)), [app, base])
  const [picked, setPicked] = useState<string[]>(saved)
  const [added, setAdded] = useState<string[]>([])
  const [typed, setTyped] = useState('')

  const found = discover.data?.pages ?? []
  const source = new Map(found.map((p) => [p.path, p.source]))
  // Saved pages first (in their order), then anything added by hand, then what was found.
  const rows = [...new Set([...saved, ...added, ...found.map((p) => p.path)])]
  const full = picked.length >= MAX_PAGES
  const dirty = picked.join('\n') !== saved.join('\n')
  useUnsaved('Pages to scan', dirty)

  function toggle(path: string) {
    setPicked((cur) => (cur.includes(path) ? cur.filter((p) => p !== path) : [...cur, path]))
  }

  function addTyped() {
    const path = toPath(base, typed)
    if (path === null) {
      toast.error(`Only pages on ${app.url} can be scanned`)
      return
    }
    if (!rows.includes(path)) setAdded((cur) => [...cur, path])
    if (!picked.includes(path) && !full) setPicked((cur) => [...cur, path])
    setTyped('')
  }

  return (
    <SettingsBlock
      title="Pages to scan"
      hint="Ticked pages are loaded by the page visit, headers and speed checks."
      more={
        <>
          <p>Find pages reads the sitemap and the links on the home page.</p>
          <p>
            Crawling checks (ZAP, load test) start from these and follow links, limited by the scan
            scope below.
          </p>
        </>
      }
    >
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="secondary"
          disabled={discover.isPending}
          onClick={() => discover.mutate(undefined, { onError: (e) => toast.error(errorText(e)) })}
        >
          {discover.isPending ? <Loader2 className="animate-spin" /> : <Search />}
          Find pages
        </Button>
        {discover.isSuccess && (
          <span className="text-xs text-muted">
            {found.length === 0
              ? 'Nothing found: no sitemap, and no links on the home page.'
              : `${found.length} page${found.length === 1 ? '' : 's'} found`}
          </span>
        )}
      </div>

      <ul className="max-h-80 divide-y divide-line overflow-y-auto rounded-lg border border-line">
        {rows.map((path) => {
          const on = picked.includes(path)
          const id = `page-${path}`
          return (
            <li key={path} className="flex items-center gap-3 px-3 py-2">
              <input
                id={id}
                type="checkbox"
                className="size-4 accent-brand"
                checked={on}
                disabled={!on && full}
                onChange={() => toggle(path)}
              />
              <label htmlFor={id} className="flex-1 truncate font-mono text-xs">
                {path}
              </label>
              {source.has(path) && (
                <span className="text-xs text-muted">
                  {SOURCE_LABEL[source.get(path) ?? ''] ?? source.get(path)}
                </span>
              )}
            </li>
          )
        })}
      </ul>

      <div className="flex items-end gap-3">
        <div className="flex-1">
          <Label htmlFor="page-add" className="mb-1.5">
            Add a page
          </Label>
          <Input
            id="page-add"
            className="font-mono"
            placeholder="/pricing"
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                addTyped()
              }
            }}
          />
        </div>
        <Button variant="secondary" disabled={!typed.trim()} onClick={addTyped}>
          <Plus />
          Add
        </Button>
      </div>

      <div className="flex items-center gap-3">
        <Button
          disabled={update.isPending || !dirty}
          onClick={() =>
            update.mutate(
              { key_pages: picked.map((p) => base + p) },
              {
                onSuccess: () => toast.success('Pages saved'),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          Save
        </Button>
        <span className={full ? 'text-xs text-fg' : 'text-xs text-muted'}>
          {picked.length} of {MAX_PAGES} picked
          {picked.length === 0 ? ' (none: the home page is scanned)' : ''}
        </span>
      </div>
    </SettingsBlock>
  )
}
