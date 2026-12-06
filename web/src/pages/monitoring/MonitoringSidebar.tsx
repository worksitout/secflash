// MonitoringSidebar: the level-2 sidebar of the Monitoring area, built like the app sidebar: the
// wordmark in the header band, the area's name, Search, then the pages in their groups (Live,
// Risk, Setup) from lib/monitoringPages. Under the open page, its places (Overview: Status, Setup
// steps; Coverage: Map, By tactic, What's tracked; Schedules: Checks, Uptime, Reports and audits)
// are entries of their own, so the area has one second sidebar and no tabs. A page's views that
// only narrow its list stay in its filter bar. Links carry the filters, so moving between pages
// keeps them; a page link doesn't carry the view, which belongs to one page. On the collapsed rail
// the places are left out; the rail opens with them on hover or focus.
// Uses: react-router, lucide-react, Sidebar (Frame, Wordmark, Item, NavGroup), ui/active-mark,
// CommandBar,
// lib/monitorFilters, lib/monitoringPages, lib/sidebar, lib/utils. Used by: ShellLayout.
import { Shield } from 'lucide-react'
import { Link, matchPath, useLocation } from 'react-router'
import { CommandBarButton } from '@/components/CommandBar'
import { Frame, Item, NavGroup, Wordmark } from '@/components/Sidebar'
import { ActiveMark } from '@/components/ui/active-mark'
import { carryFilters, monitorSearch } from '@/lib/monitorFilters'
import { MONITORING_GROUPS, type MonitoringPage, monitoringPath } from '@/lib/monitoringPages'
import { useSidebarNarrow } from '@/lib/sidebar'
import { cn } from '@/lib/utils'

function AreaName() {
  const narrow = useSidebarNarrow()
  if (narrow) return <div className="h-3" />
  return (
    <div className="flex items-center gap-2 px-4 pt-4 pb-3 font-heading text-sm font-extrabold">
      <Shield className="size-4 shrink-0" aria-hidden />
      Monitoring
    </div>
  )
}

/** The open page's places, indented under its entry. The first is the page's own address. */
function Places({ page, search }: { page: MonitoringPage; search: string }) {
  const narrow = useSidebarNarrow()
  if (narrow) return null
  const asked = new URLSearchParams(search).get('tab')
  const open = page.tabs.some((t) => t.id === asked) ? asked : page.tabs[0].id
  return (
    <ul aria-label={page.label} className="space-y-0.5 pb-1">
      {page.tabs.map((t, i) => {
        const on = t.id === open
        const to = `${monitoringPath(page.id)}${i === 0 ? carryFilters(search) : monitorSearch(search, t.id)}`
        return (
          <li key={t.id}>
            <Link
              to={to}
              aria-current={on ? 'page' : undefined}
              className={cn(
                'flex h-8 items-center gap-2 rounded-md pr-3 pl-10 text-sm no-underline transition-colors hover:bg-active-hover active:bg-active-press',
                on ? 'font-semibold text-fg' : 'text-muted hover:text-fg',
              )}
            >
              <span className="truncate">{t.label}</span>
              {on && <ActiveMark className="ml-auto" />}
            </Link>
          </li>
        )
      })}
    </ul>
  )
}

export function MonitoringSidebar() {
  const { pathname, search } = useLocation()
  const filters = carryFilters(search)
  const openId = matchPath('/monitoring/:page/*', pathname)?.params.page
  return (
    <Frame header={<Wordmark />}>
      <AreaName />
      <div className="shrink-0 px-3 pb-2">
        <CommandBarButton />
      </div>
      <nav aria-label="Monitoring" className="px-3">
        {MONITORING_GROUPS.map((group) => (
          <NavGroup key={group.label} label={group.label}>
            {group.pages.map((p) => (
              <div key={p.id}>
                <Item to={`${monitoringPath(p.id)}${filters}`} label={p.label} Icon={p.Icon} />
                {p.places && p.id === openId && <Places page={p} search={search} />}
              </div>
            ))}
          </NavGroup>
        ))}
      </nav>
    </Frame>
  )
}
