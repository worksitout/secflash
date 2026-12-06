// TopStrip: the header strip across the top of the main area. As tall as the sidebars' header band
// with the same hairline; the breadcrumb sits on the left and the page's actions on the right.
// Pages fill it from anywhere below with StripCrumbs and StripActions (portals). Outside the shell
// (a test, a page with no strip) both render in place instead. CrumbsOwned tells PageHeader that a
// layout already set the trail; AppBreadcrumb is the trail of every app page.
// Uses: React portals, Breadcrumb, HelpButton (the "?" at the right end), ShellContext. Used by: ShellLayout (the strip), PageHeader, AppLayout,
// MonitoringLayout, DocsPage, IssuesPage.
import { createContext, useContext, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Breadcrumb, type Crumb } from '@/components/Breadcrumb'
import { HelpButton } from '@/components/HelpButton'
import { useShell } from '@/components/ShellContext'

interface Slots {
  crumbs: HTMLElement | null
  actions: HTMLElement | null
}

const StripContext = createContext<Slots | null>(null)
const OwnedContext = createContext(false)

/** The strip itself plus the page under it; `children` is the rest of the main column. */
export function TopStripFrame({ children }: { children: ReactNode }) {
  const [crumbs, setCrumbs] = useState<HTMLElement | null>(null)
  const [actions, setActions] = useState<HTMLElement | null>(null)
  return (
    <StripContext.Provider value={{ crumbs, actions }}>
      <div className="flex min-w-0 flex-1 flex-col">
        <div
          data-no-print
          className="sticky top-(--top-bars) z-30 flex h-(--header-band) shrink-0 items-center gap-6 border-b border-line bg-page px-10"
        >
          <div ref={setCrumbs} className="min-w-0 flex-1" />
          <div ref={setActions} className="flex shrink-0 items-center gap-2" />
          <HelpButton />
        </div>
        {children}
      </div>
    </StripContext.Provider>
  )
}

/**
 * The trail, shown in the strip (in place when there is no strip). On a level-2 sidebar's pages it
 * starts with a "Dashboard" link (the way back the sidebar used to carry), unless it already does.
 */
export function StripCrumbs({ items: given }: { items: Crumb[] }) {
  const strip = useContext(StripContext)
  const { level2 } = useShell()
  const items = level2 && given[0]?.to !== '/' ? [{ label: 'Dashboard', to: '/' }, ...given] : given
  if (!strip) return <Breadcrumb items={items} className="mb-3" />
  return strip.crumbs ? createPortal(<Breadcrumb items={items} />, strip.crumbs) : null
}

/** The page's actions, shown at the strip's right end (in place when there is no strip). */
export function StripActions({ children }: { children: ReactNode }) {
  const strip = useContext(StripContext)
  if (!strip) return <div className="flex shrink-0 items-center gap-2">{children}</div>
  return strip.actions ? createPortal(children, strip.actions) : null
}

/** Wraps the pages of a layout that sets the trail itself, so PageHeader adds none. */
export function CrumbsOwned({ children }: { children: ReactNode }) {
  return <OwnedContext.Provider value>{children}</OwnedContext.Provider>
}

export function useCrumbsOwned() {
  return useContext(OwnedContext)
}

/** "<App> › Overview › <Page>": the way back to an app's Overview from any of its pages. */
export function AppBreadcrumb({
  appId,
  appName,
  page,
}: {
  appId: number | string
  appName?: string
  /** The page's name; none on Overview itself. */
  page?: ReactNode
}) {
  const overview = `/apps/${appId}/overview`
  return (
    <StripCrumbs
      items={[
        { label: appName ?? 'App', to: overview },
        page ? { label: 'Overview', to: overview } : { label: 'Overview' },
        ...(page ? [{ label: page }] : []),
      ]}
    />
  )
}
