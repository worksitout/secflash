// IntegrationsLink: a link that opens the Integrations pop-up (its grid, or with `id` one card or
// one category, e.g. CHANNELS_CATEGORY) on top of the page that is open, keeping that page's own
// query (filters, tabs).
// Uses: react-router, lib/integrationsLink. Used by: Alerts page, Settings → Notifications, Speed
// page, Cloud page, AddAppForm.
import { Link, type LinkProps } from 'react-router'
import { useIntegrationsTo } from '@/lib/integrationsLink'

export function IntegrationsLink({ id, ...props }: { id?: string } & Omit<LinkProps, 'to'>) {
  return <Link to={useIntegrationsTo(id)} {...props} />
}
