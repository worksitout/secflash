// ShellContext: which app the sidebar is showing (null = main sidebar), so level-3 pages such as an
// issue can breadcrumb back to where the person came from, and whether a level-2 sidebar (app,
// settings, docs, monitoring) is showing, which has no way back of its own: the trail then starts
// with a "Dashboard" link (StripCrumbs). Uses: React context.
// Used by: ShellLayout (provider), IssuePage (back link), TopStrip (StripCrumbs).
import { createContext, useContext } from 'react'

export const ShellContext = createContext<{ appId: number | null; level2?: boolean }>({
  appId: null,
})

export function useShell() {
  return useContext(ShellContext)
}
