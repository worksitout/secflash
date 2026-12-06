// SurfaceMapLink: from an attack surface issue to the app's attack surface map (Inventory >
// Domains). Renders nothing for an issue another check found.
// Uses: react-router, lucide-react, ui/button, lib/appPages (surfaceMapPath).
// Used by: IssueRow, pages/issues/IssuePage.
import { Network } from 'lucide-react'
import { Link } from 'react-router'
import { Button } from '@/components/ui/button'
import { surfaceMapPath } from '@/lib/appPages'

export function SurfaceMapLink({ appId, source }: { appId: number; source: string }) {
  if (source !== 'attack_surface') return null
  return (
    <Button size="sm" variant="ghost" asChild>
      <Link to={surfaceMapPath(appId)}>
        <Network /> Attack surface map
      </Link>
    </Button>
  )
}
