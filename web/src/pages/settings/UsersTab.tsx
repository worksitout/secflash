// UsersTab (admins only): make an invite link with the role the new person gets (Member or Admin),
// the pending invites (PendingInvites: resend, revoke), users with their role (any admin promotes
// or demotes; the last admin can't be made a member or removed, the API says so), log someone out
// everywhere, remove a user (asks first), see and remove someone's sign-in provider link, and
// set up Sign in with your provider (ProviderLoginCard). A member sees the hint.
// Uses: hooks.useUsers, hooks.useMe, hooks-account, hooks-oidc, api client, AdminOnly, CodeBlock
// (CopyButton), ConfirmDialog, PendingInvites, ProviderLoginCard, ui/*. Used by: SettingsPage.
import { useQueryClient } from '@tanstack/react-query'
import { Link2, LogOut, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import type { User } from '@/api/types'
import { api, call } from '@/api/client'
import { useMe, useUsers } from '@/api/hooks'
import { useEndUserSessions } from '@/api/hooks-account'
import { type ProviderLink, useProviderLinks } from '@/api/hooks-oidc'
import { AdminOnlyNote } from '@/components/AdminOnly'
import { CopyButton } from '@/components/CodeBlock'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { dateOnly, errorText } from '@/lib/utils'
import { PendingInvites } from './PendingInvites'
import { ProviderLoginCard, UserProviderLink } from './ProviderLoginCard'

type Role = 'member' | 'admin'

const ROLE_TEXT: Record<Role, string> = {
  member: 'Sees everything, runs reports, works issues and exports.',
  admin: 'Also deletes, approves apps, and manages users, keys and settings.',
}

function InviteCard() {
  const qc = useQueryClient()
  const [role, setRole] = useState<Role>('member')
  const [invite, setInvite] = useState<{ link: string; expires_at: string } | null>(null)

  async function makeInvite() {
    try {
      setInvite(await call(api.POST('/api/auth/invites', { body: { is_admin: role === 'admin' } })))
      void qc.invalidateQueries({ queryKey: ['invites'] })
    } catch (e) {
      toast.error(errorText(e))
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Invite someone</CardTitle>
      </CardHeader>
      <CardBody className="space-y-4">
        <div className="flex items-end gap-3">
          <div className="space-y-1.5">
            <Label htmlFor="invite-role">Role</Label>
            <Select
              id="invite-role"
              className="w-40"
              value={role}
              onValueChange={(v) => setRole(v as Role)}
            >
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </Select>
          </div>
          <Button variant="secondary" onClick={makeInvite}>
            <Link2 /> Create invite link
          </Button>
        </div>
        <p className="text-xs text-muted">{ROLE_TEXT[role]}</p>
        {invite ? (
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 truncate rounded-md border border-line bg-raised px-3 py-2 text-[0.8125rem]">
                {invite.link}
              </code>
              <CopyButton text={invite.link} />
            </div>
            <p className="text-xs text-muted">
              Works once and expires {dateOnly(invite.expires_at)}. Shown only now.
            </p>
          </div>
        ) : (
          <p className="text-sm text-muted">
            Each link lets one person create an account. There is no public sign-up.
          </p>
        )}
      </CardBody>
    </Card>
  )
}

function UserRow({ user, me, link }: { user: User; me: number | undefined; link?: ProviderLink }) {
  const qc = useQueryClient()
  const [removing, setRemoving] = useState(false)
  const [loggingOut, setLoggingOut] = useState(false)
  const [busy, setBusy] = useState(false)
  const endAll = useEndUserSessions()

  async function setRole(role: Role) {
    setBusy(true)
    try {
      await call(
        api.PATCH('/api/auth/users/{user_id}', {
          params: { path: { user_id: user.id } },
          body: { is_admin: role === 'admin' },
        }),
      )
      toast.success(`${user.email} is now ${role === 'admin' ? 'an admin' : 'a member'}`)
      void qc.invalidateQueries({ queryKey: ['users'] })
      if (user.id === me) void qc.invalidateQueries({ queryKey: ['me'] })
    } catch (e) {
      toast.error(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  async function remove() {
    try {
      await call(
        api.DELETE('/api/auth/users/{user_id}', { params: { path: { user_id: user.id } } }),
      )
      toast.success(`${user.email} removed`)
      setRemoving(false)
      void qc.invalidateQueries({ queryKey: ['users'] })
    } catch (e) {
      toast.error(errorText(e))
    }
  }

  return (
    <div className="flex items-center gap-4 border-b border-line px-5 py-3 text-sm last:border-b-0">
      <span className="min-w-0 flex-1 truncate">
        {user.email}
        {user.id === me && <span className="ml-2 text-xs text-muted">(you)</span>}
      </span>
      <Select
        aria-label={`Role of ${user.email}`}
        className="w-32"
        disabled={busy}
        value={user.is_admin ? 'admin' : 'member'}
        onValueChange={(v) => void setRole(v as Role)}
      >
        <option value="member">Member</option>
        <option value="admin">Admin</option>
      </Select>
      {link && <UserProviderLink email={user.email} link={link} />}
      {user.id !== me && (
        <>
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Log ${user.email} out everywhere`}
            onClick={() => setLoggingOut(true)}
          >
            <LogOut /> Log out
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setRemoving(true)}>
            <Trash2 /> Remove
          </Button>
        </>
      )}
      <ConfirmDialog
        open={loggingOut}
        onOpenChange={setLoggingOut}
        title={`Log ${user.email} out everywhere?`}
        description="Every session they have ends now; they can log in again. Their MCP tokens keep working (revoke those under Settings, MCP)."
        confirm="Log out everywhere"
        pending={endAll.isPending}
        onConfirm={() =>
          endAll.mutate(user.id, {
            onSuccess: (r) => {
              toast.success(`${user.email}: ${r.ended} session${r.ended === 1 ? '' : 's'} ended`)
              setLoggingOut(false)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
      <ConfirmDialog
        open={removing}
        onOpenChange={setRemoving}
        title={`Remove ${user.email}?`}
        description="They are logged out now and can no longer log in. Their MCP tokens stop working."
        confirm="Remove user"
        onConfirm={() => void remove()}
      />
    </div>
  )
}

export function UsersTab() {
  const me = useMe()
  const users = useUsers()
  const links = useProviderLinks(Boolean(me.data?.is_admin))

  if (me.data && !me.data.is_admin) {
    return <AdminOnlyNote>Ask an admin to invite someone or change a role.</AdminOnlyNote>
  }

  return (
    <div className="space-y-6">
      <InviteCard />
      <PendingInvites />
      <Card>
        <CardHeader>
          <CardTitle>Users</CardTitle>
        </CardHeader>
        {users.isLoading && <ListSkeleton rows={2} />}
        {users.data?.map((u) => (
          <UserRow
            key={u.id}
            user={u}
            me={me.data?.id}
            link={links.data?.find((l) => l.user_id === u.id)}
          />
        ))}
        <p className="border-t border-line px-5 py-3 text-xs text-muted">
          There is no limit on users. Admins and members both see every app; the last admin can’t be
          made a member or removed.
        </p>
      </Card>
      <ProviderLoginCard />
    </div>
  )
}
