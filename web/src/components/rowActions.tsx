// rowActions: what each kind of row offers, defined once. useAppRow and useReportRow return the row's actions (for RowMenu and RowMenuButton), its in-place rename
// (`rename`: the field to show in place of the name, or null) and any dialogs the actions open
// (`dialogs`, rendered once by the row). Delete moves to Trash with an Undo toast; admins only
// (useDeleteWithUndo, which Project settings uses for a project too).
// An app (not a preview) also has Pin or Unpin: it leads this person's app lists.
// Uses: RowMenu, api/hooks-trash, api/hooks (useAppAction), api/hooks-pins, DuplicateAppDialog,
// sonner. Used by: AppAccordion, ScanRow, ProjectSettingsPage.
import {
  Archive,
  ArchiveRestore,
  Copy,
  FileText,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Settings,
  Trash2,
} from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useAppAction } from '@/api/hooks'
import { usePinApp, usePinnedApps } from '@/api/hooks-pins'
import {
  type TrashKind,
  useMoveToTrash,
  useRenameApp,
  useRenameReport,
  useRestoreFromTrash,
} from '@/api/hooks-trash'
import type { App, Scan } from '@/api/types'
import { isRepoOnly } from '@/components/AppAddress'
import { DuplicateAppDialog } from '@/components/DuplicateAppDialog'
import { type RowAction, InlineName } from '@/components/RowMenu'
import { reportKindLabel } from '@/lib/scanFilters'
import { errorText } from '@/lib/utils'

type Row = {
  actions: RowAction[]
  /** The rename field to show in place of the row's name; null when not renaming. */
  rename: React.ReactNode
  /** Pop-ups the actions open: render once, anywhere in the row. */
  dialogs: React.ReactNode
}

/** Move to Trash, then say so with an Undo that brings it back. `after` runs once it has moved. */
export function useDeleteWithUndo(kind: TrashKind, id: number, name: string, after?: () => void) {
  const move = useMoveToTrash()
  const restore = useRestoreFromTrash()
  return () =>
    move.mutate(
      { kind, id },
      {
        onSuccess: () => {
          toast.success(`${name} moved to Trash`, {
            action: {
              label: 'Undo',
              onClick: () =>
                restore.mutate({ kind, id }, { onError: (e) => toast.error(errorText(e)) }),
            },
          })
          after?.()
        },
        onError: (e) => toast.error(errorText(e)),
      },
    )
}

/** The rename state of one row: `field` is the input to show while renaming. */
function useRename(opts: {
  value: string
  label: string
  save: (name: string, done: { onSuccess: () => void; onError: (e: unknown) => void }) => void
}) {
  const [renaming, setRenaming] = useState(false)
  const field = renaming ? (
    <InlineName
      value={opts.value}
      label={opts.label}
      onCancel={() => setRenaming(false)}
      onSave={(name) =>
        opts.save(name, {
          onSuccess: () => setRenaming(false),
          onError: (e) => {
            setRenaming(false)
            toast.error(errorText(e))
          },
        })
      }
    />
  ) : null
  return { field, start: () => setRenaming(true) }
}

export function useAppRow(app: App): Row {
  const [duplicating, setDuplicating] = useState(false)
  const archive = useAppAction('archive')
  const unarchive = useAppAction('unarchive')
  const pinned = usePinnedApps().has(app.id)
  const pin = usePinApp()
  const rename = useRenameApp()
  const rn = useRename({
    value: app.name,
    label: `Name of ${app.name}`,
    save: (name, done) => rename.mutate({ id: app.id, name }, done),
  })
  const del = useDeleteWithUndo('app', app.id, app.name)
  const archived = app.status === 'archived'
  const report = (e: unknown) => toast.error(errorText(e))
  const actions: RowAction[] = [
    {
      id: 'pin',
      label: pinned ? 'Unpin' : 'Pin',
      icon: pinned ? PinOff : Pin,
      hide: app.parent_id != null,
      onSelect: () => pin.mutate({ id: app.id, pinned: !pinned }, { onError: report }),
    },
    { id: 'rename', label: 'Rename', icon: Pencil, onSelect: rn.start },
    {
      id: 'preview',
      label: 'New preview',
      icon: Plus,
      to: `/apps/${app.id}/settings#previews`,
      hide: app.parent_id != null || isRepoOnly(app) || archived,
    },
    { id: 'settings', label: 'App settings', icon: Settings, to: `/apps/${app.id}/settings` },
    {
      id: 'duplicate',
      label: 'Duplicate',
      icon: Copy,
      onSelect: () => setDuplicating(true),
      hide: archived,
    },
    {
      id: 'archive',
      label: 'Archive',
      icon: Archive,
      admin: true,
      hide: archived || app.status === 'pending' || app.parent_id != null,
      onSelect: () =>
        archive.mutate(app.id, {
          onSuccess: () => toast.success(`${app.name} archived`),
          onError: report,
        }),
    },
    {
      id: 'unarchive',
      label: 'Restore from archive',
      icon: ArchiveRestore,
      admin: true,
      hide: !archived,
      onSelect: () =>
        unarchive.mutate(app.id, {
          onSuccess: () => toast.success(`${app.name} restored`),
          onError: report,
        }),
    },
    { id: 'delete', label: 'Delete', icon: Trash2, admin: true, danger: true, onSelect: del },
  ]
  return {
    actions,
    rename: rn.field,
    dialogs: <DuplicateAppDialog app={app} open={duplicating} onOpenChange={setDuplicating} />,
  }
}

export function useReportRow(scan: Scan): Row {
  const rename = useRenameReport()
  const title = scan.label || reportKindLabel(scan.kind)
  const rn = useRename({
    value: title,
    label: 'Report name',
    save: (label, done) => rename.mutate({ id: scan.id, label }, done),
  })
  const del = useDeleteWithUndo('report', scan.id, title)
  return {
    actions: [
      { id: 'open', label: 'Open report', icon: FileText, to: `/reports/${scan.id}` },
      { id: 'rename', label: 'Rename', icon: Pencil, onSelect: rn.start },
      { id: 'delete', label: 'Delete', icon: Trash2, admin: true, danger: true, onSelect: del },
    ],
    rename: rn.field,
    dialogs: null,
  }
}
