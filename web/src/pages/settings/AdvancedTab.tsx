// AdvancedTab (Settings → Advanced, admins only): the deep image scans switch (ImageScansCard),
// the key checks switch (KeyChecksCard), the package health switch (PackageHealthCard), the
// name, logo and paper size of report PDFs (PdfBrandingCard) and the metrics endpoint's token
// (MetricsCard). A member sees the "Admins only" note.
// Uses: AdminOnly, ImageScansCard, KeyChecksCard, PackageHealthCard, PdfBrandingCard,
// MetricsCard.
// Used by: SettingsPage.
import { AdminOnlyNote, useIsAdmin } from '@/components/AdminOnly'
import { ImageScansCard } from './ImageScansCard'
import { KeyChecksCard } from './KeyChecksCard'
import { MetricsCard } from './MetricsCard'
import { PackageHealthCard } from './PackageHealthCard'
import { PdfBrandingCard } from './PdfBrandingCard'

export function AdvancedTab() {
  const admin = useIsAdmin()
  if (!admin) return <AdminOnlyNote>Ask an admin to change these settings.</AdminOnlyNote>
  return (
    <div className="space-y-6">
      <ImageScansCard />
      <KeyChecksCard />
      <PackageHealthCard />
      <PdfBrandingCard />
      <MetricsCard />
    </div>
  )
}
