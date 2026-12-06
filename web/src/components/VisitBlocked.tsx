// VisitBlocked: the one notice every page that builds on the page visit shows when the site's
// firewall answered instead of the site: "Couldn't check: Vercel's firewall blocked the visit.",
// the way out with a link to the app's request header setting, and whether what the page still
// shows is from the last visit that got through.
// Uses: EmptyState (StateNote), Ago, react-router, lucide-react, src/api/schema.
// Used by: pages/app (ExposurePage, InventoryPage, OverviewPage).
import { ShieldAlert } from 'lucide-react'
import { Link } from 'react-router'
import type { components } from '@/api/schema'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'

export type VisitBlock = components['schemas']['VisitBlock']

export function VisitBlocked({
  block,
  shown,
  className,
}: {
  block: VisitBlock | null | undefined
  /** What the page still shows from the last good visit ("These lists"); omit when nothing is. */
  shown?: string
  className?: string
}) {
  if (!block) return null
  return (
    <StateNote tone="attention" icon={ShieldAlert} className={className}>
      <b className="font-semibold text-fg">{block.text}</b> {block.fix}{' '}
      <Link to={block.settings}>Open the setting</Link>
      {shown && block.last_good_at && (
        <>
          {' '}
          {shown} from the last visit that got through, <Ago iso={block.last_good_at} />.
        </>
      )}
    </StateNote>
  )
}
