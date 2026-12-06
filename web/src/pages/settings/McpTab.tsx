// McpTab (MCP → Connect → Tokens): the connections an AI assistant (Claude,
// Cursor, any MCP client) has to SecFlash, OAuth sign-ins and tokens alike. Each sets every tool to
// Allow, Ask first or Block, editable from the list; a token can expire after 30, 90 or 365 days.
// Create a token opens the form (NewToken) on the MCP page's Tokens tab. Revoke (after a
// confirm) and make a new one. Everyone manages their own; an admin sees everyone's, with whose each is. A
// member's token can never do what a member can't (admin-only tools are marked and never run).
// An admin also sets a token's danger zone in its Permissions (DangerZone); such a token carries
// a "Danger zone" mark (coloured text, small square) in the list, with what is on and when it expires. The pop-ups are
// DialogFrames: never taller than the window, buttons fixed at the bottom, and a click outside
// doesn't close them.
// Uses: Ago, AdminOnly (useIsAdmin), hooks-mcp, ToolPermissions, DangerZone, WithCatalogue,
// ConfirmDialog, lib/mcpConnect, ui/*, react-router.
// Used by: pages/mcp/ConnectBlock.
import { KeyRound, Plus, SlidersHorizontal, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useMe } from '@/api/hooks'
import { useIsAdmin } from '@/components/AdminOnly'
import {
  type McpDangerId,
  type McpModes,
  useMcpCatalogue,
  useMcpTokens,
  useRevokeMcpToken,
  useSetMcpAccess,
} from '@/api/hooks-mcp'
import { Ago } from '@/components/Ago'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogClose, DialogDescription, DialogFrame } from '@/components/ui/dialog'
import { MCP_NEW_TOKEN } from '@/lib/mcpConnect'
import { dateOnly, errorText } from '@/lib/utils'
import { DangerZone, expiryFits } from '@/pages/mcp/DangerZone'
import { ToolPermissions, accessOf, accessText } from '@/pages/mcp/ToolPermissions'
import { WithCatalogue } from '@/pages/mcp/WithCatalogue'

type Token = NonNullable<ReturnType<typeof useMcpTokens>['data']>[number]

function expiryText(expiresAt: string | null | undefined): string {
  if (!expiresAt) return ''
  const when = new Date(expiresAt)
  return when.getTime() <= Date.now() ? ' · expired' : ` · expires ${dateOnly(expiresAt)}`
}

/** `onNew`: left out, Create a token is a link to the MCP page's form; a
 * function, a button that opens the form above (MCP → Connect → Tokens); null, no button (the
 * form is open). */
export function McpTab({ onNew }: { onNew?: (() => void) | null }) {
  return <Tokens onNew={onNew} />
}

function Tokens({ onNew }: { onNew?: (() => void) | null }) {
  const me = useMe()
  const tokens = useMcpTokens()
  const cat = useMcpCatalogue()
  /** A token's danger-zone switches in words: "Manage apps and servers, Set keys…". */
  const dangerNames = (ids: McpDangerId[]) =>
    ids.map((id) => cat.data?.danger.find((d) => d.id === id)?.label ?? id).join(' · ')
  const revoke = useRevokeMcpToken()
  const [editing, setEditing] = useState<Token | null>(null)
  // The token being revoked stays set while the confirm closes, so its name doesn't flicker.
  const [revoking, setRevoking] = useState<Token | null>(null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const active = (tokens.data ?? []).filter((t) => !t.revoked_at)

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Connections</CardTitle>
          {onNew === undefined && (
            <Button asChild size="sm">
              <Link to={MCP_NEW_TOKEN}>
                <Plus /> Create a token
              </Link>
            </Button>
          )}
          {onNew && (
            <Button size="sm" onClick={onNew}>
              <Plus /> Create a token
            </Button>
          )}
        </CardHeader>
        <CardBody className="p-2">
          {tokens.isLoading && <CardSkeleton lines={2} />}
          {tokens.data && active.length === 0 && (
            <p className="px-3 py-4 text-sm text-muted">
              Nothing connected yet. Sign in from a client (see Connect a client) or make a token
              for it.
            </p>
          )}
          {active.map((t) => (
            <div
              key={t.id}
              className="flex items-center gap-3 rounded-md px-3 py-2 hover:bg-raised"
            >
              <KeyRound className="size-4 shrink-0 text-muted" aria-hidden />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="truncate font-medium">{t.name}</span>
                  {t.danger.length > 0 && (
                    <span
                      className="inline-flex shrink-0 items-center gap-1.5 text-meta font-medium text-critical-text"
                      title={dangerNames(t.danger)}
                    >
                      <span aria-hidden className="size-2 shrink-0 bg-current" />
                      Danger zone
                    </span>
                  )}
                </div>
                <div className="font-mono text-xs text-muted">
                  {t.prefix}… ·{' '}
                  {t.last_used_at ? <Ago iso={t.last_used_at} prefix="used " /> : 'never used'}
                  {t.oauth_client_id ? ' · signed in with OAuth' : ''}
                  {expiryText(t.oauth_client_id ? t.refresh_expires_at : t.expires_at)}
                </div>
                {t.created_by !== me.data?.id && (
                  <div className="text-xs text-muted">
                    {t.created_by_name
                      ? `${t.created_by_name}’s token`
                      : 'Its person was removed'}
                  </div>
                )}
                {t.danger.length > 0 && (
                  <div className="text-xs text-muted">
                    {dangerNames(t.danger)}
                    {t.danger_block && ` · off for now: ${t.danger_block}`}
                  </div>
                )}
                {t.capped.length > 0 && (
                  <div className="text-xs text-muted">
                    A member’s token: {t.capped.join(', ')} never run (admins only).
                  </div>
                )}
              </div>
              <span className="text-sm text-muted">{accessText(t.scope, t.modes)}</span>
              <Button
                variant="secondary"
                size="sm"
                aria-label={`Permissions for ${t.name}`}
                onClick={() => setEditing(t)}
              >
                <SlidersHorizontal /> Permissions
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={revoke.isPending}
                onClick={() => {
                  setRevoking(t)
                  setConfirmOpen(true)
                }}
              >
                <Trash2 /> Revoke
              </Button>
            </div>
          ))}
        </CardBody>
      </Card>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={`Revoke ${revoking?.name ?? 'this token'}?`}
        description="Any assistant or script using it loses access at once. To connect it again, make a new token or sign in again. This cannot be undone."
        confirm="Revoke token"
        pending={revoke.isPending}
        onConfirm={() => {
          const t = revoking
          if (!t) return
          revoke.mutate(t.id, {
            onSuccess: () => {
              toast.success(`${t.name} revoked`)
              setConfirmOpen(false)
            },
            onError: (err) => toast.error(errorText(err)),
          })
        }}
      />
      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        {editing && <EditAccessDialog token={editing} onDone={() => setEditing(null)} />}
      </Dialog>
    </div>
  )
}

/** Why a token can't hold danger-zone permissions; empty when it can. */
function dangerLock(token: Token): string {
  if (token.oauth_client_id)
    return 'Not for OAuth sign-ins: they renew themselves and have no fixed end. Make a token for this client.'
  if (!token.created_by_admin) return 'Not for a member’s token.'
  return ''
}

function EditAccessDialog({ token, onDone }: { token: Token; onDone: () => void }) {
  const admin = useIsAdmin()
  const save = useSetMcpAccess()
  const [modes, setModes] = useState<McpModes>(() => ({ ...token.modes }))
  const [danger, setDanger] = useState<McpDangerId[]>(() => [...token.danger])
  // Days from now the token expires once saved; null keeps the date it has.
  const [days, setDays] = useState<number | null>(null)
  // The Save button sits in the pop-up's fixed bottom row, outside the scrolling list.
  const cat = useMcpCatalogue().data
  return (
    <DialogFrame
      className="max-w-2xl"
      title={`Permissions for ${token.name}`}
      footer={
        <>
          <Button
            disabled={
              !cat ||
              save.isPending ||
              (admin &&
                danger.length > 0 &&
                days === null &&
                !expiryFits(token.expires_at, cat.danger_max_days))
            }
            onClick={() => {
              if (!cat) return
              save.mutate(
                {
                  id: token.id,
                  ...accessOf(modes, cat),
                  // The danger zone only when an admin changed it; the date only with a
                  // switch on.
                  ...(admin && danger.join() !== token.danger.join() ? { danger } : {}),
                  ...(admin && danger.length > 0 && days !== null
                    ? { danger, expires_in_days: days }
                    : {}),
                },
                {
                  onSuccess: () => {
                    toast.success('Permissions saved')
                    onDone()
                  },
                  onError: (err) => toast.error(errorText(err)),
                },
              )
            }}
          >
            Save permissions
          </Button>
          <DialogClose asChild>
            <Button variant="ghost">Cancel</Button>
          </DialogClose>
        </>
      }
    >
      <DialogDescription className="mt-0 mb-5">
        What this client may do with each tool. It applies from its next call; the client never sees
        blocked tools, and Ask first calls wait in Approvals for your OK.
      </DialogDescription>
      <WithCatalogue>
        {(c) => (
          <ToolPermissions
            catalogue={c}
            modes={modes}
            onChange={setModes}
            member={!token.created_by_admin}
            danger={
              admin && (
                <DangerZone
                  catalogue={c}
                  tokenName={token.name}
                  value={danger}
                  onChange={setDanger}
                  expiresAt={token.expires_at}
                  days={days}
                  onDays={setDays}
                  locked={dangerLock(token)}
                />
              )
            }
          />
        )}
      </WithCatalogue>
    </DialogFrame>
  )
}
