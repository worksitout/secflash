// ProtectionsPage (/protections): outside tools and services worth adding around your site, server,
// repo and domain, as cards three per row under their category. The category list sits beside the
// cards with a count each (the same panel as App settings' section list); one line of filters above
// them: search, For, Status and Cost. A card opens the tool's pop-up; ?tool=<id> opens one from a
// link. A tool whose state SecFlash doesn't know shows no state, and never a word about it.
// Uses: api/hooks-protections, PageHeader, ClearFilters, skeletons, ui/search, ui/select,
// ui/active-mark, ToolCard, ToolDialog, react-router. Used by: src/App.tsx routes.
import { useState } from 'react'
import { useSearchParams } from 'react-router'
import { type Tool, type ToolCategory, useProtectionsPage } from '@/api/hooks-protections'
import { ClearFilters } from '@/components/ClearFilters'
import { PageHeader } from '@/components/PageHeader'
import { CardSkeleton } from '@/components/skeletons'
import { ActiveMark } from '@/components/ui/active-mark'
import { SearchInput } from '@/components/ui/search'
import { Select } from '@/components/ui/select'
import { cn, errorText } from '@/lib/utils'
import { ToolCard } from './ToolCard'
import { ToolDialog } from './ToolDialog'
import { COST, STATE_LABEL } from './toolParts'

const FINE_PRINT =
  'Independent picks. Nobody paid to be listed, and SecFlash earns nothing when you sign up.'

const FOR: [string, string][] = [
  ['site', 'Your site'],
  ['server', 'Your server'],
  ['repo', 'Your code repo'],
  ['domain', 'Your domain and email'],
]

interface Filters {
  query: string
  protects: string
  state: string
  cost: string
}
const NO_FILTERS: Filters = { query: '', protects: '', state: '', cost: '' }

/** Whether a tool passes the filters. Alerts ("Being told") protect everything, so a category
 * that names nothing it protects shows under every For choice. */
function passes(tool: Tool, f: Filters, protects: Record<string, string>): boolean {
  const q = f.query.trim().toLowerCase()
  if (q && !`${tool.name} ${tool.by} ${tool.sentence}`.toLowerCase().includes(q)) return false
  const what = protects[tool.category]
  if (f.protects && what && what !== f.protects) return false
  if (f.state && tool.state !== f.state) return false
  return !f.cost || tool.cost === f.cost
}

function CategoryList({
  categories,
  pool,
  picked,
  onPick,
}: {
  categories: ToolCategory[]
  /** The tools that pass the filters, whatever their category. */
  pool: Tool[]
  picked: string
  onPick: (id: string) => void
}) {
  const entry = (id: string, label: string, count: number) => (
    <li key={id}>
      <button
        type="button"
        aria-current={picked === id ? 'true' : undefined}
        onClick={() => onPick(id)}
        className={cn(
          'flex w-full cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm',
          picked === id
            ? 'state-on'
            : 'text-muted hover:bg-active-hover hover:text-fg active:bg-active-press',
        )}
      >
        <span className="min-w-0 flex-1">{label}</span>
        {picked === id && <ActiveMark />}
        <span className="font-mono text-xs text-muted">{count}</span>
      </button>
    </li>
  )
  return (
    <nav
      aria-label="Protection categories"
      className="sticky top-[calc(var(--sticky-top)+2rem)] w-52 shrink-0 self-start"
    >
      <ul className="surface space-y-0.5 rounded-lg border border-line p-2">
        {entry('', 'Everything', pool.length)}
        {categories.map((c) =>
          entry(c.id, c.name, pool.filter((t) => t.category === c.id).length),
        )}
      </ul>
    </nav>
  )
}

export function ProtectionsPage() {
  const page = useProtectionsPage()
  const [params, setParams] = useSearchParams()
  const [category, setCategory] = useState('')
  const [filters, setFilters] = useState(NO_FILTERS)
  const set = (change: Partial<Filters>) => setFilters((f) => ({ ...f, ...change }))

  if (!page.data) {
    return (
      <div>
        <PageHeader title="Protections" />
        {page.isLoading ? (
          <CardSkeleton lines={6} />
        ) : (
          <p className="text-sm text-muted">
            {errorText(page.error, 'Could not load protections')}
          </p>
        )}
      </div>
    )
  }

  const { categories, tools } = page.data
  const protects = Object.fromEntries(categories.map((c) => [c.id, c.protects]))
  const pool = tools.filter((t) => passes(t, filters, protects))
  const groups = categories
    .filter((c) => !category || c.id === category)
    .map((c) => ({ ...c, tools: pool.filter((t) => t.category === c.id) }))
    .filter((g) => g.tools.length > 0)
  const shown = groups.reduce((n, g) => n + g.tools.length, 0)
  const filtered = Object.values(filters).some(Boolean)
  const open = tools.find((t) => t.id === params.get('tool'))
  const openTool = (id: string | null) => {
    const next = new URLSearchParams(params)
    if (id) next.set('tool', id)
    else next.delete('tool')
    setParams(next, { replace: true })
  }

  return (
    <div>
      <PageHeader title="Protections" />
      <div className="flex gap-8">
        <CategoryList categories={categories} pool={pool} picked={category} onPick={setCategory} />
        <div className="min-w-0 flex-1">
          <div className="mb-5 flex items-center gap-2">
            <SearchInput
              value={filters.query}
              onChange={(query) => set({ query })}
              label="Search protections"
              placeholder="Search"
              delay={0}
              className="max-w-xs min-w-0 flex-1"
            />
            <Select
              aria-label="For"
              value={filters.protects}
              onValueChange={(protects) => set({ protects })}
              className="w-40 shrink-0"
            >
              <option value="">For: anything</option>
              {FOR.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Status"
              value={filters.state}
              onValueChange={(state) => set({ state })}
              className="w-36 shrink-0"
            >
              <option value="">Status: any</option>
              <option value="on">{STATE_LABEL.on}</option>
              <option value="off">{STATE_LABEL.off}</option>
              <option value="attention">{STATE_LABEL.attention}</option>
            </Select>
            <Select
              aria-label="Cost"
              value={filters.cost}
              onValueChange={(cost) => set({ cost })}
              className="w-32 shrink-0"
            >
              <option value="">Cost: any</option>
              <option value="free">{COST.free}</option>
              <option value="tier">{COST.tier}</option>
              <option value="paid">{COST.paid}</option>
            </Select>
            {filtered && <ClearFilters label="Clear" onClick={() => setFilters(NO_FILTERS)} />}
            <span className="ml-auto shrink-0 font-mono text-xs text-muted">
              {shown} of {tools.length}
            </span>
          </div>

          <div className="space-y-8">
            {groups.map((g) => (
              <section key={g.id} aria-labelledby={`protect-${g.id}`}>
                <h2 id={`protect-${g.id}`} className="mb-3 font-heading text-title font-extrabold">
                  {g.name}
                </h2>
                <ul aria-label={g.name} className="grid grid-cols-3 gap-3">
                  {g.tools.map((tool) => (
                    <ToolCard key={tool.id} tool={tool} onOpen={() => openTool(tool.id)} />
                  ))}
                </ul>
              </section>
            ))}
            {groups.length === 0 && <p className="py-10 text-sm text-muted">Nothing matches.</p>}
          </div>

          <p className="mt-10 border-t border-line pt-4 text-meta text-muted">{FINE_PRINT}</p>
        </div>
      </div>
      {open && <ToolDialog tool={open} onClose={() => openTool(null)} onOpen={openTool} />}
    </div>
  )
}
