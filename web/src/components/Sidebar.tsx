// Sidebars: the main sidebar (project switcher + the main items), the app sidebar (the app's name
// and project, then its ten pages in labelled groups) and the settings sidebar (its sections).
// Only one is on screen at a time. Each starts with a header band (the wordmark, and the pin
// button) with a hairline under it, mirroring the account row at the bottom with its hairline
// above; the way back to the dashboard is the first step of the breadcrumb, not a sidebar link.
// The active item is the shared calm "on"
// look (state-on: raised neutral fill, 1px inner edge, semibold) with a small brand-yellow dot at
// its right edge (ui/active-mark); yellow stays the fill of primary buttons. Both can collapse to
// an icon rail that opens over the page on hover or keyboard focus; the pin button keeps them open
// (lib/sidebar remembers it). The main and app sidebars have a Search button for Ctrl+K. The
// Monitoring area's sidebar is built from these parts in pages/monitoring/MonitoringSidebar.
// The menu lists themselves are in sidebarNav.
// Uses: react-router, lucide-react, ui/active-mark, hooks.useApp, hooks-projects, hooks-mcp
// (approvals count), lib/project, lib/sidebar, lib/resources (CYBERWIKI_URL), sidebarNav,
// ProjectSwitcher, UserMenu, CommandBar, AppAddress (appLabel), ExternalNavItem.
// Used by: ShellLayout, MonitoringSidebar, DocsSidebar, Sidebar.test.
import { BookMarked, type LucideIcon, PanelLeftClose, PanelLeftOpen } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, NavLink } from 'react-router'
import { useApp } from '@/api/hooks'
import { useUnseenCount } from '@/api/hooks-alerts'
import { useMcpApprovals } from '@/api/hooks-mcp'
import { useProjects } from '@/api/hooks-projects'
import { useIsAdmin } from '@/components/AdminOnly'
import { appLabel } from '@/components/AppAddress'
import { CommandBarButton } from '@/components/CommandBar'
import { ExternalNavItem } from '@/components/ExternalNavItem'
import { ProjectSwitcher } from '@/components/ProjectSwitcher'
import { APP, MAIN, SETTINGS } from '@/components/sidebarNav'
import { ActiveMark } from '@/components/ui/active-mark'
import { UserMenu } from '@/components/UserMenu'
import { CYBERWIKI_URL } from '@/lib/resources'
import { SidebarNarrow, usePinned, useSidebarNarrow } from '@/lib/sidebar'
import { cn } from '@/lib/utils'

export function Item({
  to,
  label,
  Icon,
  end,
  badge,
  badgeLabel = 'unseen',
}: {
  to: string
  label: string
  Icon: LucideIcon
  end?: boolean
  /** A count shown at the right edge (a dot on the rail); hidden when 0. */
  badge?: number
  /** What the count counts, for screen readers ("3 unseen", "2 waiting"). */
  badgeLabel?: string
}) {
  const narrow = useSidebarNarrow()
  return (
    <NavLink
      to={to}
      end={end}
      title={narrow ? label : undefined}
      className={({ isActive }) =>
        cn(
          'relative flex h-9 items-center gap-3 rounded-md px-3 text-sm font-medium no-underline transition-colors [&_svg]:size-4 [&_svg]:shrink-0',
          narrow && 'justify-center gap-0', // centre the icon on the rail, like the logo/avatar
          isActive ? 'state-on' : 'text-fg hover:bg-active-hover active:bg-active-press',
        )
      }
    >
      {({ isActive }) => (
        <>
          <Icon aria-hidden />
          <span className={cn('truncate', narrow && 'sr-only')}>{label}</span>
          {badge && narrow ? (
            <span
              aria-label={`${badge} ${badgeLabel}`}
              className={cn(
                'absolute top-1.5 right-3 size-2 rounded-full bg-brand ring-2',
                isActive ? 'ring-active' : 'ring-sidebar',
              )}
            />
          ) : badge ? (
            <span
              aria-label={`${badge} ${badgeLabel}`}
              className="ml-auto min-w-5 rounded-full bg-brand px-1.5 text-center text-xs font-bold text-brand-ink"
            >
              {badge > 99 ? '99+' : badge}
            </span>
          ) : isActive && !narrow ? (
            <ActiveMark className="ml-auto" />
          ) : null}
        </>
      )}
    </NavLink>
  )
}

function PinButton({ pinned, onToggle }: { pinned: boolean; onToggle: () => void }) {
  const label = pinned ? 'Collapse sidebar' : 'Keep sidebar open'
  const Icon = pinned ? PanelLeftClose : PanelLeftOpen
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-label={label}
      title={label}
      className="ml-auto flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted hover:bg-hover hover:text-fg"
    >
      <Icon className="size-4" aria-hidden />
    </button>
  )
}

/** The header band: the wordmark (a small mark on the rail) and the pin button, with a hairline
 * under it like the account row's above. */
function Header({
  pinned,
  onToggle,
  collapsible = true,
  children,
}: {
  pinned: boolean
  onToggle: () => void
  collapsible?: boolean
  children: React.ReactNode
}) {
  const narrow = useSidebarNarrow()
  // shrink-0: a long sidebar (the docs) must not squash the logo row in the flex column.
  return (
    <div className="flex h-(--header-band) shrink-0 items-center gap-2 border-b border-line px-3">
      {narrow ? (
        <img
          aria-label="SecFlash"
          alt="SecFlash"
          src={`${import.meta.env.BASE_URL}brand/secflash-icon.svg`}
          className="mx-auto size-8"
        />
      ) : (
        <>
          <div className="min-w-0 flex-1 pl-2">{children}</div>
          {collapsible ? <PinButton pinned={pinned} onToggle={onToggle} /> : null}
        </>
      )}
    </div>
  )
}

/** Whether a dropdown opened from inside this sidebar is showing (its trigger is expanded). */
function menuOpenIn(el: Element): boolean {
  return el.querySelector('[aria-haspopup][aria-expanded="true"]') !== null
}

// A static sidebar (collapsible={false}) always stays open at full width with no pin or hover
// rail — for a focused context like Settings, where the section names must always be readable
// and there is little content width to reclaim by collapsing.
export function Frame({
  header,
  children,
  collapsible = true,
}: {
  header: React.ReactNode
  children: React.ReactNode
  collapsible?: boolean
}) {
  const [pinned, setPinned] = usePinned()
  const [open, setOpen] = useState(false)
  const asideRef = useRef<HTMLElement>(null)
  const narrow = collapsible ? !pinned && !open : false
  const full = !collapsible || pinned

  // A dropdown opened from the sidebar (project switcher, user menu) renders outside it and takes
  // focus, which reads as leaving the sidebar: it would start closing, move the menu's anchor and
  // flicker. While a menu is open the sidebar stays open; once it closes, the sidebar closes too
  // unless the pointer or focus is still on it.
  useEffect(() => {
    const aside = asideRef.current
    if (!collapsible || !aside) return
    const observer = new MutationObserver(() => {
      if (
        !menuOpenIn(aside) &&
        !aside.matches(':hover') &&
        !aside.contains(document.activeElement)
      ) {
        setOpen(false)
      }
    })
    observer.observe(aside, { subtree: true, attributes: true, attributeFilter: ['aria-expanded'] })
    return () => observer.disconnect()
  }, [collapsible])

  return (
    // The outer box keeps the page's layout width; the sidebar itself is fixed and, when
    // unpinned, grows over the page instead of pushing it.
    <div
      data-no-print
      className={cn('shrink-0', full ? 'w-(--sidebar-width)' : 'w-(--sidebar-rail)')}
    >
      <aside
        ref={asideRef}
        onMouseEnter={collapsible ? () => setOpen(true) : undefined}
        onMouseLeave={
          collapsible
            ? (e) => {
                if (!menuOpenIn(e.currentTarget)) setOpen(false)
              }
            : undefined
        }
        onFocus={collapsible ? () => setOpen(true) : undefined}
        onBlur={
          collapsible
            ? (e) => {
                const to = e.relatedTarget as Node | null
                if (!e.currentTarget.contains(to) && !menuOpenIn(e.currentTarget)) setOpen(false)
              }
            : undefined
        }
        data-narrow={narrow || undefined}
        className={cn(
          // Above the header strip (z-30), so an unpinned sidebar that grows covers it. Only the nav
          // scrolls: the header band, the project or app block, search and the account stay put.
          'fixed top-(--top-bars) left-0 z-40 flex h-[calc(100vh-var(--top-bars))] flex-col overflow-hidden border-r border-line bg-sidebar transition-[width] duration-150 ease-out',
          '[&>:not(nav)]:shrink-0 [&>nav]:min-h-0 [&>nav]:flex-1 [&>nav]:overflow-y-auto [&>nav]:pb-3',
          narrow ? 'w-(--sidebar-rail)' : 'w-(--sidebar-width)',
          collapsible && !pinned && open && 'shadow-2xl',
        )}
      >
        <SidebarNarrow.Provider value={narrow}>
          <Header
            pinned={pinned}
            collapsible={collapsible}
            onToggle={() => {
              setPinned(!pinned)
              setOpen(false)
            }}
          >
            {header}
          </Header>
          {children}
          <div className="mt-auto shrink-0 border-t border-line p-3">
            <UserMenu />
          </div>
        </SidebarNarrow.Provider>
      </aside>
    </div>
  )
}

// A labelled group of nav items. On the full sidebar the label is a quiet muted caption; on the
// collapsed rail (no room for text) it becomes a thin divider so the groups still read apart. A
// group with no label but not the first gets a divider above it too (the bottom connect/help row).
export function NavGroup({
  label,
  divider,
  children,
}: {
  label?: string
  divider?: boolean
  children: React.ReactNode
}) {
  const narrow = useSidebarNarrow()
  return (
    <div className={label || divider ? 'pt-3' : undefined}>
      {label ? (
        narrow ? (
          <div className="mx-2 mb-2 border-t border-line" />
        ) : (
          <div className="px-3 pb-1 text-xs font-medium tracking-wider text-muted uppercase">
            {label}
          </div>
        )
      ) : divider ? (
        <div className="mx-2 mb-2 border-t border-line" />
      ) : null}
      <div className="space-y-1">{children}</div>
    </div>
  )
}

// The project picker under the header band's hairline, with a "Project" caption. On the collapsed
// rail the caption is dropped (the switcher is icon-only there).
function ProjectSection() {
  const narrow = useSidebarNarrow()
  return (
    <div className={narrow ? 'px-2 py-3' : 'px-3 pt-3 pb-4'}>
      {!narrow && (
        <div className="mb-1.5 px-1 text-xs font-medium tracking-wider text-muted uppercase">
          Project
        </div>
      )}
      <ProjectSwitcher />
    </div>
  )
}

/** The main sidebar. `wikiUrl` is the Cyberwiki's address (lib/resources); empty leaves it out. */
export function MainSidebar({ wikiUrl = CYBERWIKI_URL }: { wikiUrl?: string }) {
  const unseen = useUnseenCount()
  return (
    <Frame header={<Wordmark />}>
      <ProjectSection />
      <div className="shrink-0 px-3 pb-2">
        <CommandBarButton />
      </div>
      <nav aria-label="Main" className="px-3">
        {MAIN.map((group, gi) => (
          <NavGroup key={group.label ?? gi} label={group.label} divider={gi > 0 && !group.label}>
            {group.items.map(([to, label, Icon]) => (
              <Item
                key={to}
                to={to}
                label={label}
                Icon={Icon}
                end={to === '/'}
                badge={to === '/alerts' ? unseen.data : undefined}
              />
            ))}
            {group.label === 'Resources' && wikiUrl ? (
              <ExternalNavItem href={wikiUrl} label="Cyberwiki" Icon={BookMarked} />
            ) : null}
          </NavGroup>
        ))}
      </nav>
    </Frame>
  )
}

/** The header band's content on every sidebar. */
export function Wordmark() {
  // A link home: the way back when a page fails before its breadcrumb is drawn.
  return (
    <Link to="/" className="block w-fit" aria-label="SecFlash">
      <img
        alt=""
        src={`${import.meta.env.BASE_URL}brand/secflash-logo-light.svg`}
        className="logo-on-light h-9 w-auto"
      />
      <img
        alt=""
        src={`${import.meta.env.BASE_URL}brand/secflash-logo-dark-yellowshield.svg`}
        className="logo-on-dark h-9 w-auto"
      />
    </Link>
  )
}

/** An app page's link. Issues is the Issues list kept to this app, with the app's sidebar. */
function appPageHref(appId: number, page: string): string {
  return page === 'issues' ? `/issues?app=${appId}&from=app` : `/apps/${appId}/${page}`
}

export function AppSidebar({ appId }: { appId: number }) {
  const app = useApp(appId)
  const projects = useProjects()
  const project = projects.data?.find((p) => p.id === app.data?.project_id)
  // The wordmark in the header band, then the app it belongs to, then the app's pages. The way up
  // to the dashboard is the breadcrumb's first step.
  return (
    <Frame header={<Wordmark />}>
      <AppIdentity host={app.data ? appLabel(app.data) : undefined} project={project?.name} />
      <div className="shrink-0 px-3 pb-2">
        <CommandBarButton />
      </div>
      <nav aria-label="App" className="px-3">
        {APP.map((group, gi) => (
          <NavGroup key={group.label ?? gi} label={group.label} divider={gi > 0 && !group.label}>
            {group.items.map(([page, label, Icon]) => (
              <Item key={page} to={appPageHref(appId, page)} label={label} Icon={Icon} />
            ))}
          </NavGroup>
        ))}
      </nav>
    </Frame>
  )
}

/** The app's name and its project, shown under the back link. Hidden on the collapsed rail. */
function AppIdentity({ host, project }: { host?: string; project?: string }) {
  const narrow = useSidebarNarrow()
  if (narrow) return <div className="h-3" />
  return (
    <div className="min-w-0 px-4 pt-4 pb-3 leading-tight">
      <span title={host} className="block truncate font-heading text-sm font-extrabold">
        {host ?? '...'}
      </span>
      {project ? <span className="block truncate text-xs text-muted">{project}</span> : null}
    </div>
  )
}

export function SettingsSidebar() {
  const admin = useIsAdmin()
  // Ask-first calls waiting for an admin: the same query (and 15 s refresh) as the MCP section's
  // Approvals, so the sidebar adds no polling of its own. Members never see a count.
  const approvals = useMcpApprovals(admin)
  const waiting = admin ? (approvals.data?.pending.length ?? 0) : 0
  return (
    <Frame collapsible={false} header={<Wordmark />}>
      <h2 className="shrink-0 px-4 pt-4 pb-2 font-heading text-lg font-extrabold">Settings</h2>
      <nav aria-label="Settings" className="space-y-1 px-3">
        {SETTINGS.filter(([section]) => admin || section !== 'trash').map(
          ([section, label, Icon]) => (
            <Item
              key={section}
              to={`/settings/${section}`}
              label={label}
              Icon={Icon}
              badge={section === 'mcp' ? waiting : undefined}
              badgeLabel={section === 'mcp' ? 'waiting' : undefined}
            />
          ),
        )}
      </nav>
    </Frame>
  )
}
