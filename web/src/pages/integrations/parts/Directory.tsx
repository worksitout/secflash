// The grid side of the Integrations pop-up: the category list on the left (All, then Speed, Code,
// Work tracking, Alert channels, Hosting and cloud, Server, AI, each with its count), the search
// box, the All / Connected / Not connected filter (admins, who see the status) and close X on top,
// and the cards (one section per group under All, or the picked category's sections: Alert
// channels has three). Search matches the name, tagline, purpose and group; the counts follow the
// filter. A member sees the cards without their status, under a note that an admin sets them up.
// Uses: lib/integrations, lib/integrationTypes, AdminOnly, ui/search, ui/select, ui/dialog,
// ui/active-mark, IntegrationCard. Used by: IntegrationsModal.
import { useEffect, useRef } from 'react'
import type { SettingsData } from '@/api/types'
import { AdminOnlyNote } from '@/components/AdminOnly'
import { ActiveMark } from '@/components/ui/active-mark'
import { DialogCloseButton, DialogTitle } from '@/components/ui/dialog'
import { SearchInput } from '@/components/ui/search'
import { Select } from '@/components/ui/select'
import type { Integration } from '@/lib/integrationTypes'
import { CATEGORIES, GROUPS, INTEGRATIONS } from '@/lib/integrations'
import { cn } from '@/lib/utils'
import { IntegrationCard, type Status } from './IntegrationCard'
import { statusOf } from './status'

/** 'all' or a CATEGORIES id. */
export type Category = string
/** Which cards show by status: all, only connected, or only the ones not connected. */
export type Show = 'all' | 'connected' | 'none'

function matches(it: Integration, q: string): boolean {
  const group = GROUPS.find((g) => g.id === it.group)
  const text = [it.name, it.tagline, it.purpose, group?.label, group?.title].join(' ')
  return text.toLowerCase().includes(q)
}

export function Directory({
  settings,
  category,
  onCategory,
  query,
  onQuery,
  show = 'all',
  onShow,
  onOpen,
  focusId,
}: {
  /** null: a member, who sees the cards but not what is set up. */
  settings: SettingsData | null
  category: Category
  onCategory: (c: Category) => void
  query: string
  onQuery: (q: string) => void
  /** The status filter; a member (no settings) always sees all. */
  show?: Show
  onShow?: (s: Show) => void
  onOpen: (id: string) => void
  /** The card to put focus on when coming back from its detail. */
  focusId?: string | null
}) {
  const grid = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!focusId) return
    grid.current?.querySelector<HTMLElement>(`[data-card="${focusId}"]`)?.focus()
  }, [focusId])

  const q = query.trim().toLowerCase()
  const shown = (it: Integration) =>
    !settings ||
    show === 'all' ||
    (statusOf(it, settings) === 'connected') === (show === 'connected')
  const found = INTEGRATIONS.filter((it) => (!q || matches(it, q)) && shown(it))
  const picked = CATEGORIES.find((c) => c.id === category)
  const groups = GROUPS.filter((g) => !picked || picked.groups.includes(g.id))
    .map((g) => ({ ...g, items: found.filter((it) => it.group === g.id) }))
    .filter((g) => g.items.length > 0)
  const status = (it: Integration): Status | null => (settings ? statusOf(it, settings) : null)
  const connected = settings
    ? INTEGRATIONS.filter((it) => statusOf(it, settings) === 'connected').length
    : null

  const entry = (id: Category, label: string, count: number) => (
    <li key={id}>
      <button
        type="button"
        aria-current={category === id ? 'true' : undefined}
        onClick={() => onCategory(id)}
        className={cn(
          'flex h-9 w-full cursor-pointer items-center gap-2 rounded-md px-3 text-left text-sm font-medium transition-colors',
          category === id ? 'state-on' : 'text-fg hover:bg-active-hover active:bg-active-press',
        )}
      >
        <span className="flex-1 truncate">{label}</span>
        {category === id && <ActiveMark />}
        <span className="font-mono text-xs text-muted">{count}</span>
      </button>
    </li>
  )

  return (
    <div className="grid min-h-0 flex-1 grid-cols-[15rem_minmax(0,1fr)]">
      <aside className="flex min-h-0 flex-col border-r border-line bg-sidebar">
        <div className="px-6 pt-6 pb-4">
          <DialogTitle className="pr-0">Integrations</DialogTitle>
          {connected !== null && (
            <p className="mt-1 text-xs text-muted">
              {connected} of {INTEGRATIONS.length} connected
            </p>
          )}
        </div>
        <nav aria-label="Integration categories" className="min-h-0 overflow-y-auto px-3 pb-4">
          <ul className="flex flex-col gap-0.5">
            {entry('all', 'All', INTEGRATIONS.filter(shown).length)}
            {CATEGORIES.map((c) =>
              entry(
                c.id,
                c.label,
                INTEGRATIONS.filter((it) => c.groups.includes(it.group) && shown(it)).length,
              ),
            )}
          </ul>
        </nav>
      </aside>

      <div className="flex min-h-0 flex-col">
        <div className="flex items-center gap-3 border-b border-line px-8 py-4">
          <SearchInput
            value={query}
            onChange={onQuery}
            label="Search integrations"
            placeholder="Search integrations"
            delay={0}
            className="max-w-md flex-1"
          />
          {settings && onShow && (
            <Select
              aria-label="Show"
              value={show}
              onValueChange={(v) => onShow(v as Show)}
              className="w-44"
            >
              <option value="all">All</option>
              <option value="connected">Connected</option>
              <option value="none">Not connected</option>
            </Select>
          )}
          <DialogCloseButton className="ml-auto" />
        </div>
        <div ref={grid} className="min-h-0 flex-1 space-y-8 overflow-y-auto px-8 py-6">
          {!settings && (
            <AdminOnlyNote>Keys and alert channels are set up by an admin.</AdminOnlyNote>
          )}
          {groups.map((g) => (
            <section key={g.id} aria-labelledby={`int-group-${g.id}`}>
              <h3 id={`int-group-${g.id}`} className="mb-3 font-heading text-title font-extrabold">
                {g.title}
              </h3>
              <ul aria-label={g.title} className="grid grid-cols-3 gap-3">
                {g.items.map((it) => (
                  <IntegrationCard
                    key={it.id}
                    it={it}
                    status={status(it)}
                    onOpen={() => onOpen(it.id)}
                  />
                ))}
              </ul>
            </section>
          ))}
          {groups.length === 0 && (
            <p className="py-10 text-sm text-muted">
              {q
                ? `No integration matches “${query.trim()}”.`
                : show === 'connected'
                  ? 'Nothing connected here yet.'
                  : 'Everything here is connected.'}
            </p>
          )}
        </div>
      </div>
    </div>
  )
}
