// TrashTab (Settings → Trash, admins only): what was deleted and is waiting. Each row says what it
// is (app, project or report), who deleted it, when, and when it goes for good (30 days later, by
// the daily cleanup). Restore brings it back; Delete forever asks first and can't be undone. A
// member sees the "Admins only" note.
// Uses: api/hooks-trash, AdminOnly, ConfirmDialog, EmptyState, Ago, ui/*. Used by: SettingsPage.
import { Trash2, Undo2 } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useDeleteForever, useRestoreFromTrash, useTrash } from '@/api/hooks-trash'
import type { components } from '@/api/schema'
import { AdminOnlyNote, useIsAdmin } from '@/components/AdminOnly'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { EmptyState } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { dateTime, errorText } from '@/lib/utils'

type Item = components['schemas']['TrashItemOut']

const KIND_LABEL: Record<Item['kind'], string> = {
  app: 'App',
  project: 'Project',
  report: 'Report',
}

/** "in 12 days" until `iso`, or "today". */
export function goesIn(iso: string, now = Date.now()): string {
  const days = Math.ceil((new Date(iso).getTime() - now) / 86_400_000)
  if (days <= 0) return 'today'
  return days === 1 ? 'in 1 day' : `in ${days} days`
}

export function TrashTab() {
  const admin = useIsAdmin()
  const trash = useTrash()
  if (!admin) return <AdminOnlyNote>Only an admin can see what is in Trash.</AdminOnlyNote>
  if (trash.isLoading) return <ListSkeleton rows={3} />
  if (trash.isError) return <QueryError query={trash} what="Trash" />
  const items = trash.data ?? []
  if (items.length === 0)
    return (
      <EmptyState
        icon={Trash2}
        title="Trash is empty"
        text="Deleted apps, projects and reports wait here for 30 days."
      />
    )
  return (
    <Card>
      <div className="flex items-center gap-4 border-b border-line px-5 py-2 text-xs text-muted">
        <span className="w-16 shrink-0">Type</span>
        <span className="flex-1">Name</span>
        <span className="w-48 shrink-0">Deleted</span>
        <span className="w-28 shrink-0">Goes for good</span>
        <span className="w-56 shrink-0" />
      </div>
      {items.map((item) => (
        <TrashRow key={`${item.kind}-${item.id}`} item={item} />
      ))}
    </Card>
  )
}

function TrashRow({ item }: { item: Item }) {
  const restore = useRestoreFromTrash()
  const remove = useDeleteForever()
  const [confirming, setConfirming] = useState(false)
  return (
    <div className="flex items-center gap-4 border-b border-line px-5 py-3 last:border-b-0">
      <span className="w-16 shrink-0 text-sm text-muted">{KIND_LABEL[item.kind]}</span>
      <div className="min-w-0 flex-1">
        <div className="truncate font-medium first-letter:uppercase">{item.name}</div>
        {item.note && <div className="truncate text-xs text-muted">{item.note}</div>}
      </div>
      <div className="w-48 shrink-0 text-xs text-muted">
        {dateTime(item.deleted_at)}
        {item.deleted_by_name && <div className="truncate">by {item.deleted_by_name}</div>}
      </div>
      <span className="w-28 shrink-0 text-sm">{goesIn(item.purge_at)}</span>
      <div className="flex w-56 shrink-0 justify-end gap-1">
        <Button
          variant="secondary"
          size="sm"
          disabled={restore.isPending}
          onClick={() =>
            restore.mutate(
              { kind: item.kind, id: item.id },
              {
                onSuccess: () => toast.success(`${item.name} restored`),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          <Undo2 /> Restore
        </Button>
        <Button
          variant="destructive"
          size="sm"
          disabled={remove.isPending}
          onClick={() => setConfirming(true)}
        >
          <Trash2 /> Delete forever
        </Button>
      </div>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={`Delete ${item.name} forever?`}
        description={`${
          item.kind === 'report'
            ? 'The report is'
            : item.kind === 'project'
              ? 'The project, its apps, their scans and issues are'
              : 'The app, its scans and issues are'
        } deleted for good. This cannot be undone.`}
        confirm="Delete forever"
        pending={remove.isPending}
        onConfirm={() =>
          remove.mutate(
            { kind: item.kind, id: item.id },
            {
              onSuccess: () => {
                toast.success(`${item.name} deleted`)
                setConfirming(false)
              },
              onError: (e) => toast.error(errorText(e)),
            },
          )
        }
      />
    </div>
  )
}
