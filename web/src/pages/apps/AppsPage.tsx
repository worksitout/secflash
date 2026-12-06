// AppsPage (/apps): the list of apps as an accordion (one open at a time, 25 apps then Load more)
// with a filter box (name, address or repo), "Add app" as the header's action (the pop-up: website
// or repo only), and pending-app approval on the pending rows. New report is on each app's row.
// The Archived chip shows the archived apps (history kept, nothing runs); an admin restores one
// from its menu.
// Uses: hooks.useApps, hooks.useHome (scores, uptime and SSL per app), AppAccordion, AddAppDialog,
// ui/search, ui/chip-tabs, EmptyState, QueryError. Used by: src/App.tsx routes.
import { Archive, Globe } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useApps, useHome } from '@/api/hooks'
import type { AppSummary } from '@/api/types'
import { AddAppButton } from '@/components/AddAppDialog'
import { AppAccordion, AppRowsSkeleton } from '@/components/AppAccordion'
import { EmptyState } from '@/components/EmptyState'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { SearchInput } from '@/components/ui/search'

export default function AppsPage() {
  const [view, setView] = useState('active')
  const archived = view === 'archived'
  const apps = useApps(archived)
  const home = useHome()
  const [filter, setFilter] = useState('')
  const [openId, setOpenId] = useState<number | null>(null)
  const q = filter.trim().toLowerCase()
  const shown = (apps.data ?? []).filter(
    (s) =>
      !q ||
      s.name.toLowerCase().includes(q) ||
      (s.url ?? '').toLowerCase().includes(q) ||
      (s.repo ?? '').toLowerCase().includes(q),
  )
  const summaries = useMemo(
    () => new Map<number, AppSummary>((home.data?.apps ?? []).map((s) => [s.app.id, s])),
    [home.data],
  )

  return (
    <div className="max-w-6xl">
      <PageHeader title="Apps" actions={<AddAppButton />} />
      {apps.isLoading && <AppRowsSkeleton rows={3} />}
      <QueryError query={apps} what="the apps" />
      {apps.data && (
        <div className="mb-4 flex items-center justify-between gap-3">
          <ChipTabs
            label="Apps shown"
            tabs={[
              { value: 'active', label: 'Apps' },
              { value: 'archived', label: 'Archived' },
            ]}
            value={view}
            onChange={setView}
          />
          {apps.data.length > 0 && (
            <SearchInput
              label="Search apps"
              placeholder="Search name or address"
              value={filter}
              onChange={setFilter}
              className="w-64"
            />
          )}
        </div>
      )}
      {apps.data && apps.data.length === 0 && archived && (
        <EmptyState
          icon={Archive}
          title="Nothing archived"
          text="An archived app keeps its issues and reports and stops everything else."
        />
      )}
      {apps.data && apps.data.length === 0 && !archived && (
        <EmptyState
          icon={Globe}
          title="Add your first app"
          text="A website, or a GitHub repo on its own."
          action={<AddAppButton />}
        />
      )}
      {apps.data && apps.data.length > 0 && (
        <div className="space-y-4">
          {shown.length > 0 ? (
            <AppAccordion
              apps={shown}
              summaries={summaries}
              summariesReady={!home.isLoading}
              openId={openId}
              onToggle={(id) => setOpenId((cur) => (cur === id ? null : id))}
            />
          ) : (
            <p className="text-sm text-muted">No app matches "{filter}".</p>
          )}
        </div>
      )}
    </div>
  )
}
