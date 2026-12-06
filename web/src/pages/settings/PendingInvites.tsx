// PendingInvites (Settings → Users, admins only): invite links not used yet, newest first, with who
// made each, when, when it expires (or that it has) and the role it gives. Resend makes a new link
// (shown once, with Copy) and kills the old one; Revoke kills it (asks first).
// Uses: hooks-account, CodeBlock (CopyButton), ConfirmDialog, ui/*, lib/utils. Used by: UsersTab.
import { RefreshCw, X } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type PendingInvite,
  useInvites,
  useResendInvite,
  useRevokeInvite,
} from '@/api/hooks-account'
import { CopyButton } from '@/components/CodeBlock'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { dateOnly, errorText } from '@/lib/utils'

function InviteRow({ invite }: { invite: PendingInvite }) {
  const resend = useResendInvite()
  const revoke = useRevokeInvite()
  const [link, setLink] = useState('')
  const [confirming, setConfirming] = useState(false)
  const role = invite.is_admin ? 'Admin' : 'Member'

  return (
    <div className="space-y-2 border-b border-line px-5 py-3 text-sm last:border-b-0">
      <div className="flex items-center gap-4">
        <div className="min-w-0 flex-1">
          <div className="truncate">
            {role} invite
            {invite.created_by_email && (
              <span className="text-muted"> · by {invite.created_by_email}</span>
            )}
          </div>
          <div className="text-xs text-muted">
            Made {dateOnly(invite.created_at)} ·{' '}
            {invite.expired ? (
              <span className="text-critical-text">expired {dateOnly(invite.expires_at)}</span>
            ) : (
              `expires ${dateOnly(invite.expires_at)}`
            )}
          </div>
        </div>
        <Button
          variant="secondary"
          size="sm"
          disabled={resend.isPending}
          aria-label={`Resend the ${role.toLowerCase()} invite from ${dateOnly(invite.created_at)}`}
          onClick={() =>
            resend.mutate(invite.id, {
              onSuccess: (r) => {
                setLink(r.link)
                toast.success('New link made. The old one no longer works.')
              },
              onError: (e) => toast.error(errorText(e)),
            })
          }
        >
          <RefreshCw /> Resend
        </Button>
        <Button
          variant="ghost"
          size="sm"
          aria-label={`Revoke the ${role.toLowerCase()} invite from ${dateOnly(invite.created_at)}`}
          onClick={() => setConfirming(true)}
        >
          <X /> Revoke
        </Button>
      </div>
      {link && (
        <div className="flex items-center gap-2">
          <code className="min-w-0 flex-1 truncate rounded-md border border-line bg-raised px-3 py-2 text-[0.8125rem]">
            {link}
          </code>
          <CopyButton text={link} />
        </div>
      )}
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="Revoke this invite?"
        description="Its link stops working at once. You can make a new invite any time."
        confirm="Revoke invite"
        pending={revoke.isPending}
        onConfirm={() =>
          revoke.mutate(invite.id, {
            onSuccess: () => {
              toast.success('Invite revoked')
              setConfirming(false)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </div>
  )
}

export function PendingInvites() {
  const invites = useInvites()
  if (invites.isLoading) return <ListSkeleton rows={1} />
  if (!invites.data?.length) return null
  return (
    <Card>
      <CardHeader>
        <CardTitle>Pending invites</CardTitle>
      </CardHeader>
      {invites.data.map((i) => (
        <InviteRow key={i.id} invite={i} />
      ))}
    </Card>
  )
}
