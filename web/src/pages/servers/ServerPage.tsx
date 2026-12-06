// ServerPage (/servers/:id): one box (name, host, SSH port, remove, Run audit) with its machine
// health and malware watch (the box SecFlash runs on) or uptime, its newest audit and what that
// saw, its audit schedule, and its protections and harden steps with real status, copyable
// commands and Verify (ProtectionCards). An unknown ID shows "Server not found".
// Uses: hooks-servers, MachineHealthCard, MalwareWatch, UptimeCard, AuditCard, ServerInventory,
// ScheduleCard, ProtectionCards, PageHeader, Button, Dialog, NotFound, AdminOnly (Remove and the
// schedule are admins only).
// Used by: src/App.tsx routes.
import { Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { toast } from 'sonner'
import type { components } from '@/api/schema'
import { useDeleteServer, useServer } from '@/api/hooks-servers'
import { AdminOnlyHint, useIsAdmin } from '@/components/AdminOnly'
import { DetailError } from '@/components/NotFound'
import { PageHeader } from '@/components/PageHeader'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { errorText } from '@/lib/utils'
import { AuditCard, RunAuditButton } from './AuditCard'
import { MachineHealthCard } from './MachineHealthCard'
import { MalwareWatch } from './MalwareWatch'
import { ProtectionCards } from './ProtectionCards'
import { ScheduleCard } from './ScheduleCard'
import { ServerInventory } from './ServerInventory'
import { UptimeCard } from './UptimeCard'

type Server = components['schemas']['ServerOut']

export function ServerPage() {
  const { id } = useParams()
  const server = useServer(Number(id))
  if (server.isLoading) return <CardSkeleton lines={4} />
  if (!server.data)
    return (
      <DetailError query={server} noun="server" back={{ to: '/servers', label: 'All servers' }} />
    )
  return <ServerDetail server={server.data} />
}

function RemoveServer({ server }: { server: Server }) {
  const del = useDeleteServer()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const admin = useIsAdmin()
  if (!admin) return <AdminOnlyHint />
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button variant="destructive" onClick={() => setOpen(true)}>
        <Trash2 aria-hidden /> Remove
      </Button>
      <DialogContent>
        <DialogTitle>Remove {server.name}?</DialogTitle>
        <DialogDescription>
          SecFlash stops auditing {server.host}. Nothing on the server itself changes.
        </DialogDescription>
        <div className="mt-5 flex justify-end gap-2">
          <DialogClose asChild>
            <Button variant="ghost">Cancel</Button>
          </DialogClose>
          <Button
            variant="destructive"
            disabled={del.isPending}
            onClick={() =>
              del.mutate(server.id, {
                onSuccess: () => {
                  toast.success(`${server.name} removed`)
                  void navigate('/servers')
                },
                onError: (e) => toast.error(errorText(e)),
              })
            }
          >
            Remove server
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function ServerDetail({ server }: { server: Server }) {
  return (
    <div>
      <PageHeader
        title={server.name}
        subtitle={
          server.is_local
            ? `${server.host} · the box SecFlash runs on`
            : `${server.host} · SSH port ${server.ssh_port}`
        }
        back={{ to: '/servers', label: 'Servers' }}
        actions={
          <>
            <RunAuditButton serverId={server.id} />
            {!server.is_local && <RemoveServer server={server} />}
          </>
        }
      />

      {server.is_local ? (
        <MachineHealthCard server={server} />
      ) : (
        <UptimeCard serverId={server.id} />
      )}
      {server.is_local && <MalwareWatch serverId={server.id} />}
      <AuditCard serverId={server.id} isLocal={server.is_local} />
      <ServerInventory serverId={server.id} isLocal={server.is_local} />
      <ScheduleCard server={server} />

      <ProtectionCards serverId={server.id} isLocal={server.is_local} />
    </div>
  )
}
