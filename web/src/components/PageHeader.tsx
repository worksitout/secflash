// PageHeader: the page title with an optional fact line under it (an address, a date, a count;
// never an explainer). The way back and the actions go to the header strip: the trail is `crumbs`,
// else `back` plus the title, else the title alone, unless a layout already set one.
// Uses: TopStrip. Used by: every page.
import type { ReactNode } from 'react'
import type { Crumb } from '@/components/Breadcrumb'
import { StripActions, StripCrumbs, useCrumbsOwned } from '@/components/TopStrip'

export function PageHeader({
  title,
  subtitle,
  back,
  crumbs,
  actions,
}: {
  title: ReactNode
  subtitle?: ReactNode
  back?: { to: string; label: string }
  /** The whole trail, when the page knows better than `back` or the title. */
  crumbs?: Crumb[]
  actions?: ReactNode
}) {
  const owned = useCrumbsOwned()
  const trail =
    crumbs ??
    (back
      ? [back, { label: title }]
      : owned
        ? null
        : [{ label: title }])
  return (
    <header className="mb-6">
      {trail && <StripCrumbs items={trail} />}
      {actions && <StripActions>{actions}</StripActions>}
      <h1 className="truncate text-display tracking-tight">{title}</h1>
      {subtitle && <div className="mt-1.5 text-body text-muted">{subtitle}</div>}
    </header>
  )
}
