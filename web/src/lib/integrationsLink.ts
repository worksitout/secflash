// The Integrations pop-up lives in the URL: ?integrations opens its grid and ?integrations=<id>
// (e.g. ?integrations=github) one card, or with a category id (?integrations=channels) the grid
// on that category, on top of whatever page is open, so any link, error message or the API can
// point at a card or a category. useIntegrationsTo builds such a link that keeps the
// page and its own query; useIntegrationsModal reads and changes it.
// Uses: react-router. Used by: pages/integrations (the pop-up), UserMenu, CommandBar, RepoLink,
// SettingsPage (the old tab's address), links across the app.
import { useLocation, useSearchParams, type To } from 'react-router'

export const INTEGRATIONS_PARAM = 'integrations'

/** The old Settings → Integrations address and the ?open=<id> it took, as a link to the pop-up
 * on Home. */
export function integrationsHome(id?: string | null): To {
  return { pathname: '/', search: `?${INTEGRATIONS_PARAM}${id ? `=${id}` : ''}` }
}

/** A link to the pop-up (on one card, a category, or its grid) on the page that is open now. */
export function useIntegrationsTo(id?: string): To {
  const { pathname, search, hash } = useLocation()
  const p = new URLSearchParams(search)
  p.set(INTEGRATIONS_PARAM, id ?? '')
  return { pathname, search: `?${p.toString()}`, hash }
}

/** Whether the pop-up is open, which card it shows, and ways to move around in it. Opening it and
 * opening a card add a history entry (browser Back returns to the grid, then closes it); going
 * back to the grid and closing replace the entry. */
export function useIntegrationsModal() {
  const [params, setParams] = useSearchParams()
  const open = params.has(INTEGRATIONS_PARAM)
  const id = params.get(INTEGRATIONS_PARAM) || null

  function set(value: string | null, replace: boolean) {
    setParams(
      (prev) => {
        const p = new URLSearchParams(prev)
        if (value === null) p.delete(INTEGRATIONS_PARAM)
        else p.set(INTEGRATIONS_PARAM, value)
        return p
      },
      { replace, preventScrollReset: true },
    )
  }

  return {
    open,
    id,
    openGrid: () => set('', open),
    openCard: (card: string) => set(card, false),
    back: () => set('', true),
    close: () => set(null, true),
  }
}
