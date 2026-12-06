// Pending apps (added over MCP, waiting for approval): PendingActions is the Approve / Reject pair
// on a pending app's row. Nothing scans a pending app until it is approved. Reject deletes the
// app, so it asks first. Both are admins only: a member sees the "Admins only" hint instead.
// Uses: hooks.useAppAction, hooks.useDeleteApp, AppAddress (appLabel), ConfirmDialog, sonner.
// Used by: AppAccordion (the pending rows on Home and Apps).
import { Check, X } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useAppAction, useDeleteApp } from '@/api/hooks'
import { AdminOnlyHint, useIsAdmin } from '@/components/AdminOnly'
import { appLabel } from '@/components/AppAddress'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/utils'

export function PendingActions({ app }: { app: App }) {
  const approve = useAppAction('approve')
  const reject = useDeleteApp()
  const [confirming, setConfirming] = useState(false)
  const admin = useIsAdmin()
  if (!admin) return <AdminOnlyHint className="shrink-0" />
  return (
    <div className="flex shrink-0 gap-2">
      <Button
        size="sm"
        disabled={approve.isPending}
        onClick={() =>
          approve.mutate(app.id, {
            onSuccess: () => toast.success(`${app.name} approved`),
            onError: (e) => toast.error(errorText(e)),
          })
        }
      >
        <Check /> Approve
      </Button>
      <Button
        size="sm"
        variant="destructive"
        disabled={reject.isPending}
        onClick={() => setConfirming(true)}
      >
        <X /> Reject
      </Button>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={`Reject ${app.name}?`}
        description={`The app moves to Trash and ${app.url ?? appLabel(app)} is not checked. An admin can restore it from Settings → Trash for 30 days.`}
        confirm="Reject app"
        pending={reject.isPending}
        onConfirm={() =>
          reject.mutate(app.id, {
            onSuccess: () => {
              toast.success(`${app.name} moved to Trash`)
              setConfirming(false)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </div>
  )
}
