// HeartbeatsPage (/monitoring/heartbeats): the jobs with no web address that ping SecFlash (a
// nightly backup, a cron job, a queue worker), for the picked project or app. One row each: name
// (and the app or server it is about), state (up, late, down with why, paused, no ping yet), last
// ping, next expected, timing, and its menu (edit, pause or resume, new ping address, delete). An
// admin adds one; the ping address is shown once, after making it or asking for a new one.
// Uses: hooks-heartbeats, AdminOnly, Ago, ConfirmDialog, EmptyState, QueryError, RowMenu,
// skeletons, ui (button, card, dialog), lib/monitorScope, lib/schedules (nextText),
// MonitoringFrame, useMonitorView, HeartbeatDialog, heartbeatText.
// Used by: src/App.tsx routes.
import { HeartPulse, KeyRound, Pause, Pencil, Play, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type Heartbeat,
  type HeartbeatCreated,
  useDeleteHeartbeat,
  useHeartbeats,
  useNewPingAddress,
  useSaveHeartbeat,
} from '@/api/hooks-heartbeats'
import { useIsAdmin } from '@/components/AdminOnly'
import { Ago } from '@/components/Ago'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { EmptyState } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { type RowAction, RowMenuButton } from '@/components/RowMenu'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { useMonitorScope } from '@/lib/monitorScope'
import { nextText } from '@/lib/schedules'
import { cn, errorText } from '@/lib/utils'
import { HeartbeatDialog, PingAddressDialog } from './HeartbeatDialog'
import { REASON, schedule, STATE } from './heartbeatText'
import { MonitoringFrame } from './MonitoringLayout'
import { useMonitorView } from './useMonitorView'

const COLUMNS = 'grid grid-cols-[minmax(0,1fr)_10rem_8rem_8rem_12rem_2rem] items-center gap-4'

function State({ h }: { h: Heartbeat }) {
  const look = STATE[h.state]
  return (
    <span className="flex min-w-0 flex-col">
      <span className="inline-flex items-center gap-1.5 text-body">
        <span aria-hidden className={cn('size-2 rounded-full', look.dot)} />
        {look.label}
      </span>
      {h.reason && <span className="truncate text-meta text-muted">{REASON[h.reason]}</span>}
    </span>
  )
}

function Next({ h }: { h: Heartbeat }) {
  if (h.state === 'paused' || h.state === 'new' || h.state === 'down' || !h.due_at)
    return <span className="text-body text-muted">–</span>
  return <span className="text-body">{h.state === 'late' ? 'Overdue' : nextText(h.due_at)}</span>
}

type Open =
  | { kind: 'new' }
  | { kind: 'edit'; h: Heartbeat }
  | { kind: 'address'; name: string; created: HeartbeatCreated }
  | { kind: 'delete'; h: Heartbeat }
  | null

function Row({ h, onOpen }: { h: Heartbeat; onOpen: (o: Open) => void }) {
  const save = useSaveHeartbeat()
  const renew = useNewPingAddress()
  const about = h.app_name || h.server_name
  function togglePause() {
    save.mutate(
      {
        id: h.id,
        body: {
          name: h.name,
          project_id: h.project_id,
          app_id: h.app_id,
          server_id: h.server_id,
          every_minutes: h.every_minutes,
          grace_minutes: h.grace_minutes,
          paused: !h.paused,
        },
      },
      {
        onSuccess: () => toast.success(h.paused ? 'Heartbeat resumed' : 'Heartbeat paused'),
        onError: (err) => toast.error(errorText(err)),
      },
    )
  }
  const actions: RowAction[] = [
    {
      id: 'edit',
      label: 'Edit',
      icon: Pencil,
      admin: true,
      onSelect: () => onOpen({ kind: 'edit', h }),
    },
    {
      id: 'pause',
      label: h.paused ? 'Resume' : 'Pause',
      icon: h.paused ? Play : Pause,
      admin: true,
      onSelect: togglePause,
    },
    {
      id: 'address',
      label: 'New ping address',
      icon: KeyRound,
      admin: true,
      onSelect: () =>
        renew.mutate(h.id, {
          onSuccess: (created) => onOpen({ kind: 'address', name: h.name, created }),
          onError: (err) => toast.error(errorText(err)),
        }),
    },
    {
      id: 'delete',
      label: 'Delete',
      icon: Trash2,
      admin: true,
      danger: true,
      onSelect: () => onOpen({ kind: 'delete', h }),
    },
  ]
  return (
    <div data-testid={`heartbeat-${h.id}`} className={cn(COLUMNS, 'min-h-14 px-5 py-2.5')}>
      <div className="min-w-0">
        <div className="truncate text-body font-medium">{h.name}</div>
        {about && <div className="truncate text-meta text-muted">{about}</div>}
      </div>
      <State h={h} />
      <Ago iso={h.last_ping_at} className="text-body" />
      <Next h={h} />
      <span className="text-body">{schedule(h)}</span>
      <RowMenuButton actions={actions} label={`Actions for ${h.name}`} />
    </div>
  )
}

export function HeartbeatsPage() {
  const view = useMonitorView('heartbeats')
  const admin = useIsAdmin()
  const { projectId, appId } = useMonitorScope()
  const list = useHeartbeats(projectId, appId)
  const remove = useDeleteHeartbeat()
  const [open, setOpen] = useState<Open>(null)
  const close = () => setOpen(null)
  const add = admin && (
    <Button size="sm" onClick={() => setOpen({ kind: 'new' })}>
      <Plus aria-hidden /> Add heartbeat
    </Button>
  )
  const rows = list.data?.heartbeats ?? []
  return (
    <MonitoringFrame view={view}>
      {list.isLoading ? (
        <ListSkeleton rows={3} />
      ) : !list.data ? (
        <QueryError query={list} what="heartbeats" />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={HeartPulse}
          title="No heartbeats yet"
          text="A backup, a cron job or a worker calls its ping address each time it runs. A missed call is an alert."
          action={add || undefined}
        />
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>Heartbeats</CardTitle>
            {add}
          </CardHeader>
          <div
            aria-hidden
            className={cn(COLUMNS, 'border-b border-line px-5 py-2 text-meta text-muted')}
          >
            <span>Name</span>
            <span>State</span>
            <span>Last ping</span>
            <span>Next expected</span>
            <span>Timing</span>
            <span />
          </div>
          <div className="divide-y divide-line">
            {rows.map((h) => (
              <Row key={h.id} h={h} onOpen={setOpen} />
            ))}
          </div>
        </Card>
      )}
      <Dialog open={open !== null && open.kind !== 'delete'} onOpenChange={(o) => !o && close()}>
        {open?.kind === 'new' && <HeartbeatDialog onDone={close} />}
        {open?.kind === 'edit' && (
          <HeartbeatDialog key={open.h.id} editing={open.h} onDone={close} />
        )}
        {open?.kind === 'address' && (
          <PingAddressDialog name={open.name} created={open.created} onDone={close} />
        )}
      </Dialog>
      <ConfirmDialog
        open={open?.kind === 'delete'}
        onOpenChange={(o) => !o && close()}
        title={open?.kind === 'delete' ? `Delete ${open.h.name}?` : ''}
        description="Its ping address stops working and no more alerts come from it. This cannot be undone."
        confirm="Delete heartbeat"
        pending={remove.isPending}
        onConfirm={() =>
          open?.kind === 'delete' &&
          remove.mutate(open.h.id, {
            onSuccess: () => (toast.success('Heartbeat deleted'), close()),
            onError: (err) => toast.error(errorText(err)),
          })
        }
      />
    </MonitoringFrame>
  )
}

export default HeartbeatsPage
