// An app's pages, in sidebar order, as [path segment, label]: the names the app sidebar, its
// breadcrumb ("<App> › Overview › <Page>") and the Ctrl+K command bar all use.
// surfaceMapPath is the one place the attack surface map's address is written.
// Uses: nothing. Used by: pages/app/AppLayout, lib/commandItems, components/SurfaceMapLink.
export const APP_PAGES: [string, string][] = [
  ['overview', 'Overview'],
  ['reports', 'Reports'],
  ['visuals', 'Visuals'],
  ['security', 'Security'],
  ['exposure', 'Exposure'],
  ['speed', 'Speed'],
  ['email', 'Email and domain'],
  ['uptime', 'Uptime and SSL'],
  ['inventory', 'Inventory'],
  ['settings', 'App settings'],
]

/** Sections of the Security page that used to be pages of their own, as [anchor, label]: the
 * command bar still finds them by name. */
export const SECURITY_PAGE_SECTIONS: [string, string][] = [
  ['privacy-scripts', 'Privacy and scripts'],
  ['code', 'Code'],
]

/** The label of an app page's path segment ("uptime" -> "Uptime and SSL"), or null. */
export function appPageLabel(segment: string | undefined): string | null {
  return APP_PAGES.find(([s]) => s === segment)?.[1] ?? null
}

/** The attack surface map: Inventory, Domains tab, map view. */
export const surfaceMapPath = (appId: number) => `/apps/${appId}/inventory?tab=domains&view=map`
