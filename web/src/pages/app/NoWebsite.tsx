// NoWebsite: what a website-only page of a repo-only app (a GitHub repo, no address) shows instead
// of its checks: the page title, one line and, for an admin, Add website (which makes it a normal
// app). Uptime, Speed, Exposure and Email and domain use it.
// Uses: EmptyState, PageHeader, AdminOnly (useIsAdmin), AppAddress, ChangeAddressDialog.
// Used by: UptimePage, SpeedPage, ExposurePage, EmailPage.
import { Globe } from 'lucide-react'
import type { App } from '@/api/types'
import { useIsAdmin } from '@/components/AdminOnly'
import { appLabel } from '@/components/AppAddress'
import { EmptyState } from '@/components/EmptyState'
import { PageHeader } from '@/components/PageHeader'
import { ChangeAddressButton } from './ChangeAddressDialog'

export const NO_WEBSITE = "This app has no website, so there's nothing to check here."

export function NoWebsite({ app, title }: { app: App; title: string }) {
  const admin = useIsAdmin()
  return (
    <div className="max-w-5xl space-y-6">
      <PageHeader title={title} subtitle={appLabel(app)} />
      <EmptyState
        icon={Globe}
        title="No website"
        text={NO_WEBSITE}
        action={admin ? <ChangeAddressButton app={app} /> : undefined}
      />
    </div>
  )
}
