// Roles in the dashboard (Admin and Member): useIsAdmin, the short "Admins only" hint, a note for a
// whole page a member can't use, and AdminFieldset, which locks one settings block for a member
// (every field and button inside is disabled, with the hint above). The API enforces the same
// rules; this only hides or locks what a member can't use. The role comes from RoleContext, which
// RequireAuth fills from the logged-in account; outside it (tests, previews) everyone counts as an
// admin, which is safe because the API decides.
// Uses: EmptyState (StateNote), lucide-react. Used by: settings tabs, App settings,
// servers, projects, scans, pending apps.
import { Lock } from 'lucide-react'
import { createContext, type ReactNode, useContext } from 'react'
import { StateNote } from '@/components/EmptyState'
import { cn } from '@/lib/utils'

export const ADMINS_ONLY = 'Admins only'

/** The logged-in person's role: true for an admin. Set by RequireAuth. */
export const RoleContext = createContext(true)

/** True for an admin. */
export function useIsAdmin(): boolean {
  return useContext(RoleContext)
}

/** The small "Admins only" mark beside a control a member can't use. */
export function AdminOnlyHint({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 text-xs text-muted', className)}>
      <Lock className="size-3.5" aria-hidden /> {ADMINS_ONLY}
    </span>
  )
}

/** For a page or card a member can't use: one quiet line saying who can. */
export function AdminOnlyNote({ children }: { children: ReactNode }) {
  return (
    <StateNote tone="neutral" icon={Lock}>
      {ADMINS_ONLY}. {children}
    </StateNote>
  )
}

/** Locks one settings block for a member: shows the hint and disables everything inside. */
export function AdminFieldset({ children }: { children: ReactNode }) {
  const admin = useIsAdmin()
  if (admin) return <>{children}</>
  return (
    <fieldset disabled className="relative min-w-0" aria-label={ADMINS_ONLY}>
      <AdminOnlyHint className="absolute top-5 right-6" />
      {children}
    </fieldset>
  )
}
