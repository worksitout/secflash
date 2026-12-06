// useMonitorView: one Monitoring page's place in the URL: its view (?tab=), the filters every page
// shares, and the ones this page really applies. A name that isn't a known repo or server is
// dropped, so a stale link can't empty a list behind a dropdown that says "All". The project and
// the app in the URL are the scope picker's (lib/monitorScope): they are carried along untouched,
// and Clear filters leaves them.
// Uses: react-router, lib/monitorFilters, lib/monitoringPages, sources.
// Used by: every Monitoring page, MonitoringFrame, FilterBar.
import { useSearchParams } from 'react-router'
import {
  type MonitorFilters,
  clearedMonitorFilters,
  pageFilters,
  readMonitorFilters,
  writeMonitorFilters,
} from '@/lib/monitorFilters'
import { type MonitoringPageId, monitoringPage } from '@/lib/monitoringPages'
import { type MonitorSources, useMonitorSources } from './sources'

function known(f: MonitorFilters, sources: MonitorSources): MonitorFilters {
  if (!sources.ready) return f
  const has = (list: { name: string }[], name: string) => list.some((s) => s.name === name)
  return {
    ...f,
    repo: has(sources.repos, f.repo) ? f.repo : '',
    server: has(sources.servers, f.server) ? f.server : '',
  }
}

export function useMonitorView(id: MonitoringPageId) {
  const page = monitoringPage(id)!
  const [params, setParams] = useSearchParams()
  const sources = useMonitorSources()
  const all = known(readMonitorFilters(params), sources)
  const first = page.tabs[0]?.id ?? ''
  const asked = params.get('tab')
  const tab = page.tabs.some((t) => t.id === asked) ? (asked as string) : first
  const inUrl = (t: string) => (t === first ? '' : t)
  const write = (f: MonitorFilters) =>
    setParams(writeMonitorFilters(f, inUrl(tab)), { replace: true })

  return {
    page,
    tab,
    sources,
    /** What this page applies: a dropdown it doesn't show counts as not set. */
    filters: pageFilters(all, page.filters),
    update: (patch: Partial<MonitorFilters>) => write({ ...all, ...patch }),
    clear: () => write({ ...clearedMonitorFilters(), project: all.project, app: all.app }),
    // A place is kept in the history, so Back returns to it; a filter change replaces the entry.
    setTab: (t: string) =>
      setParams(writeMonitorFilters(all, inUrl(t)), { replace: !page.places }),
  }
}

export type MonitorView = ReturnType<typeof useMonitorView>
