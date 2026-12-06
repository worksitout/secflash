// BackupsCard (Settings → General, admins only): backup files of the SecFlash database, made on
// the server by the worker. Until a backup password is saved the card shows the password field;
// after that, Back up now, the state of the last run and the files (manual and nightly) with
// their date and size, each with Download and Delete (asks first). The password is write-only.
// Uses: hooks-backups, ConfirmDialog, skeletons, ui/*, lib/utils, lucide-react.
// Used by: GeneralTab.
import { Download, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type BackupFile,
  type Backups,
  useBackUpNow,
  useBackups,
  useDeleteBackup,
  useSaveBackupPassword,
} from '@/api/hooks-backups'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/input'
import { cn, dateTime, errorText } from '@/lib/utils'

const MIN_PASSWORD = 8
const KIND_LABEL: Record<BackupFile['kind'], string> = { manual: 'Manual', nightly: 'Nightly' }

/** "812 KB", "14.2 MB", "1.3 GB". */
export function sizeText(bytes: number): string {
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  return `${(bytes / 1024 ** 3).toFixed(1)} GB`
}

/** The header's status: a small square mark and plain coloured text. Nothing before a first run. */
function RunStatus({ data }: { data: Backups }) {
  const last = data.last_run
  if (!data.running && !last) return null
  const [mark, text, label] = data.running
    ? ['bg-info', 'text-info-text', 'Making a backup']
    : last?.ok
      ? ['bg-ok', 'text-ok', `Last backup ${dateTime(last.at)}`]
      : ['bg-critical', 'text-critical-text', `Backup failed ${dateTime(last?.at)}`]
  return (
    <span className={cn('flex items-center gap-2 text-sm', text)}>
      <span aria-hidden className={cn('inline-block size-2 shrink-0', mark)} />
      {label}
    </span>
  )
}

function PasswordForm({ onDone, canCancel }: { onDone: () => void; canCancel: boolean }) {
  const save = useSaveBackupPassword()
  const [password, setPassword] = useState('')
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate(password, {
          onSuccess: () => {
            setPassword('')
            toast.success('Backup password saved')
            onDone()
          },
          onError: (err) => toast.error(errorText(err)),
        })
      }}
    >
      <Label htmlFor="backup-password">Backup password ({MIN_PASSWORD} characters or more)</Label>
      <div className="flex items-center gap-2">
        <Input
          id="backup-password"
          type="password"
          autoComplete="new-password"
          className="w-80"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Button type="submit" disabled={password.length < MIN_PASSWORD || save.isPending}>
          Save
        </Button>
        {canCancel && (
          <Button type="button" variant="ghost" onClick={onDone}>
            Cancel
          </Button>
        )}
      </div>
      <p className="text-sm text-muted">A backup file cannot be opened without this password.</p>
    </form>
  )
}

function FileRow({ file, onDelete }: { file: BackupFile; onDelete: () => void }) {
  return (
    <div className="flex items-center gap-4 border-t border-line px-5 py-3 text-sm">
      <div className="min-w-0 flex-1">
        <div className="truncate font-mono">{file.name}</div>
        <div className="text-xs text-muted">
          {KIND_LABEL[file.kind]} · {dateTime(file.created_at)} · {sizeText(file.size)}
        </div>
      </div>
      <Button asChild variant="secondary" size="sm">
        <a href={file.file} download={file.name} aria-label={`Download ${file.name}`}>
          <Download /> Download
        </a>
      </Button>
      <Button variant="ghost" size="sm" aria-label={`Delete ${file.name}`} onClick={onDelete}>
        <Trash2 /> Delete
      </Button>
    </div>
  )
}

export function BackupsCard() {
  const backups = useBackups()
  const start = useBackUpNow()
  const remove = useDeleteBackup()
  const [changing, setChanging] = useState(false)
  const [deleting, setDeleting] = useState<BackupFile | null>(null)
  if (backups.isLoading) return <CardSkeleton lines={3} />
  if (!backups.data)
    return (
      <p className="text-sm text-muted">{errorText(backups.error, 'Could not load the setting')}</p>
    )
  const data = backups.data
  const failed = !data.running && data.last_run && !data.last_run.ok ? data.last_run.error : ''
  return (
    <Card>
      <CardHeader>
        <CardTitle>Backups</CardTitle>
        <RunStatus data={data} />
      </CardHeader>
      <CardBody className="space-y-3">
        {!data.password_set || changing ? (
          <PasswordForm canCancel={data.password_set} onDone={() => setChanging(false)} />
        ) : (
          <div className="flex items-center gap-2">
            <Button
              disabled={data.running || start.isPending}
              onClick={() => start.mutate(undefined, { onError: (e) => toast.error(errorText(e)) })}
            >
              Back up now
            </Button>
            <Button variant="secondary" onClick={() => setChanging(true)}>
              Change password
            </Button>
          </div>
        )}
        {failed && <p className="font-mono text-xs break-words text-critical-text">{failed}</p>}
      </CardBody>
      {data.files.map((file) => (
        <FileRow key={`${file.kind}/${file.name}`} file={file} onDelete={() => setDeleting(file)} />
      ))}
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => !open && setDeleting(null)}
        title="Delete this backup?"
        description={`${deleting?.name ?? ''} is removed from the server. This cannot be undone.`}
        confirm="Delete"
        pending={remove.isPending}
        onConfirm={() =>
          deleting &&
          remove.mutate(deleting, {
            onSuccess: () => {
              setDeleting(null)
              toast.success('Backup deleted')
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </Card>
  )
}
