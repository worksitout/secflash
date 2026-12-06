// SetupItems: one setup step's list: a tick from what is really set up, where it stands in a few
// words, and a link to where it's done. A member sees "An admin has to do this" on what they can't
// change. Used by both the wizard and the Setup steps tab, so they can't disagree.
// Uses: hooks-monitoring (type), AdminOnly (useIsAdmin), ui/button, lucide-react, react-router.
// Used by: SetupWizard, SetupSteps.
import { Circle, CircleCheck, Lock } from 'lucide-react'
import { Link } from 'react-router'
import type { SetupItem } from '@/api/hooks-monitoring'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'

function Row({ item, onOpen }: { item: SetupItem; onOpen?: () => void }) {
  const admin = useIsAdmin()
  const blocked = item.admin_only && !admin
  return (
    <li className="flex items-center gap-3 py-2.5">
      {item.done ? (
        <CircleCheck className="size-5 shrink-0 text-ok" aria-hidden />
      ) : (
        <Circle className="size-5 shrink-0 text-muted" aria-hidden />
      )}
      <div className="min-w-0 flex-1">
        <div className="text-sm font-medium">
          {item.title}
          {item.optional && <span className="ml-2 text-xs font-normal text-muted">Optional</span>}
          <span className="sr-only">{item.done ? ': done' : ': not done yet'}</span>
        </div>
        <p className="text-xs text-muted">{item.detail}</p>
      </div>
      <div className="flex shrink-0 justify-end">
        {blocked ? (
          !item.done && (
            <span className="inline-flex items-center gap-1 text-xs text-muted">
              <Lock className="size-3.5" aria-hidden /> An admin has to do this
            </span>
          )
        ) : (
          <Button asChild variant="secondary" size="sm">
            <Link to={item.href} onClick={onOpen} aria-label={`Open ${item.title}`}>
              Open
            </Link>
          </Button>
        )}
      </div>
    </li>
  )
}

export function SetupItems({ items, onOpen }: { items: SetupItem[]; onOpen?: () => void }) {
  return (
    <ul className="divide-y divide-line">
      {items.map((i) => (
        <Row key={i.id} item={i} onOpen={onOpen} />
      ))}
    </ul>
  )
}
