// SessionsCard (Settings → Account): where you are logged in. Each session shows its browser and
// system, the address it was last used from and when, and "via Google" when it started at the
// sign-in provider; this one is marked. Log out one other
// session, or every other one at once (asks first).
// Uses: hooks-account, Ago, ConfirmDialog, skeletons, ui/*, lib/utils. Used by: AccountTab.
import { LogOut, Monitor } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useEndOtherSessions, useEndSession, useMySessions } from '@/api/hooks-account'
import { Ago } from '@/components/Ago'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'

export function SessionsCard() {
  const sessions = useMySessions()
  const endOne = useEndSession()
  const endOthers = useEndOtherSessions()
  const [confirming, setConfirming] = useState(false)
  const others = (sessions.data ?? []).filter((s) => !s.current).length

  return (
    <Card>
      <CardHeader>
        <CardTitle>Sessions</CardTitle>
        <Button
          variant="secondary"
          size="sm"
          disabled={others === 0 || endOthers.isPending}
          onClick={() => setConfirming(true)}
        >
          <LogOut /> Log out other sessions
        </Button>
      </CardHeader>
      {sessions.isLoading && <ListSkeleton rows={2} />}
      {sessions.isError && (
        <p className="px-5 py-3 text-sm text-muted">
          {errorText(sessions.error, 'Could not load your sessions')}
        </p>
      )}
      {sessions.data?.map((s) => (
        <div
          key={s.id}
          className="flex items-center gap-4 border-b border-line px-5 py-3 text-sm last:border-b-0"
        >
          <Monitor className="size-4 shrink-0 text-muted" aria-hidden />
          <div className="min-w-0 flex-1">
            <div className="truncate">
              {s.browser} on {s.os}
              {s.via && <span className="ml-2 text-xs text-muted">via {s.via}</span>}
              {s.current && <span className="ml-2 text-xs text-muted">(this one)</span>}
            </div>
            <div className="truncate font-mono text-xs text-muted">
              {s.ip || 'unknown address'} ·{' '}
              {s.current ? 'now' : <Ago iso={s.last_seen_at ?? s.created_at} prefix="used " />}
            </div>
          </div>
          {!s.current && (
            <Button
              variant="ghost"
              size="sm"
              aria-label={`Log out ${s.browser} on ${s.os}`}
              disabled={endOne.isPending}
              onClick={() =>
                endOne.mutate(s.id, {
                  onSuccess: () => toast.success('Logged out'),
                  onError: (e) => toast.error(errorText(e)),
                })
              }
            >
              <LogOut /> Log out
            </Button>
          )}
        </div>
      ))}
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="Log out your other sessions?"
        description={`Every browser but this one is logged out (${others}). Your MCP tokens keep working.`}
        confirm="Log out others"
        pending={endOthers.isPending}
        onConfirm={() =>
          endOthers.mutate(undefined, {
            onSuccess: (r) => {
              toast.success(`${r.ended} session${r.ended === 1 ? '' : 's'} logged out`)
              setConfirming(false)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </Card>
  )
}
