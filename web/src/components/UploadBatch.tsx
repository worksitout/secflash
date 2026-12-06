// UploadBatch: several repo zips picked at once in the Add app pop-up. They go up strictly one
// after another (useUploadQueue), each becoming its own app, named after its file, exactly as a
// single upload does. Before each file the server is asked whether it has room (askRoom). A list
// shows each file's state: waiting, waiting for a free slot or for disk space (the server takes a
// few at once and its disk is small; nothing is sent meanwhile), uploading with its percent, done
// with a link to the app, failed with the reason and a Retry, or refused before sending (not a
// zip, over the size limit, larger than the server's disk) with the reason. Above
// it, how many are in ("2 of 5 uploaded"). A failure doesn't stop the rest. While files are still
// going, `onRunning` hands the pop-up a way to stop them, so it can ask before closing.
// A done file's link opens the app in a new tab while others are still going, so they keep going.
// Uses: react-router, lucide-react, api/uploads, hooks-limits, useUploadQueue, AddAppForm (project
// picker), ui/button. Used by: UploadForm.
import { Check, RotateCw, Upload as UploadIcon } from 'lucide-react'
import { useEffect } from 'react'
import { Link } from 'react-router'
import { useLimits } from '@/api/hooks-limits'
import {
  askRoom,
  checkFile,
  DELETED_NOTE,
  fileSize,
  stemOf,
  type Upload,
  type UploadWanted,
  useSendUpload,
} from '@/api/uploads'
import { ProjectField, useTargetProject } from '@/components/AddAppForm'
import { Button } from '@/components/ui/button'
import { type QueueItem, useUploadQueue } from '@/components/useUploadQueue'

/** Hands the pop-up a way to stop the run while files are still going, and null once they aren't. */
export type OnRunning = (stop: (() => void) | null) => void

function State({
  item,
  running,
  onRetry,
  onOpen,
}: {
  item: QueueItem<Upload>
  running: boolean
  onRetry: () => void
  onOpen?: () => void
}) {
  if (item.state === 'waiting') return <span className="text-muted">Waiting</span>
  // The server has no room at the moment: this one is tried again shortly.
  if (item.state === 'held') {
    return (
      <span className="text-muted">
        {item.waitsFor === 'disk' ? 'Waiting for disk space' : 'Waiting for a free slot'}
      </span>
    )
  }
  if (item.state === 'uploading') {
    const pct = Math.round(item.progress * 100)
    return (
      <span className="flex items-center gap-2">
        <span
          role="progressbar"
          aria-label={`Uploading ${item.file.name}`}
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
          className="h-1.5 w-20 overflow-hidden rounded-full bg-track"
        >
          <span className="block h-full rounded-full bg-fg" style={{ width: `${pct}%` }} />
        </span>
        <span className="tabular-nums">{pct < 100 ? `${pct}%` : 'Checking'}</span>
      </span>
    )
  }
  if (item.state === 'done') {
    return (
      <span className="flex items-center gap-2">
        <Check className="size-4 text-ok" aria-hidden />
        Done
        {item.result && (
          <Link
            to={`/apps/${item.result.app_id}/overview`}
            target={running ? '_blank' : undefined}
            rel={running ? 'noreferrer' : undefined}
            onClick={running ? undefined : onOpen}
          >
            Open app
            <span className="sr-only"> {stemOf(item.file.name)}</span>
          </Link>
        )}
      </span>
    )
  }
  return (
    <span className="flex items-center gap-2">
      <span className="text-critical">{item.state === 'failed' ? 'Failed' : 'Not sent'}</span>
      {item.state === 'failed' && (
        <Button type="button" variant="secondary" size="sm" onClick={onRetry}>
          <RotateCw /> Retry
          <span className="sr-only"> {item.file.name}</span>
        </Button>
      )}
    </span>
  )
}

export function UploadBatch({
  files,
  kind,
  limitNote,
  onDone,
  onRunning,
  onBack,
}: {
  files: File[]
  kind: UploadWanted
  /** What an upload of this kind can't do (UploadForm's line). */
  limitNote: string
  onDone?: () => void
  onRunning?: OnRunning
  /** Back to choosing files; offered until the run starts. */
  onBack: () => void
}) {
  const limits = useLimits()
  const maxMb = limits.data?.upload_mb
  const send = useSendUpload()
  const project = useTargetProject()
  const queue = useUploadQueue<Upload>(
    files,
    (file, onProgress, signal) =>
      send.mutateAsync({
        file,
        kind,
        name: stemOf(file.name),
        projectId: project.target,
        onProgress: (sent, total) => onProgress(total ? sent / total : 0),
        signal,
      }),
    (file) => checkFile(file, maxMb),
    (file, signal) => askRoom(file.size, signal),
  )
  const { items, running, stop } = queue
  const total = items.length
  const done = items.filter((i) => i.state === 'done').length
  const failed = items.filter((i) => i.state === 'failed')
  const started = running || items.some((i) => i.state !== 'waiting')
  const at = items.filter((i) => !['waiting', 'held', 'uploading'].includes(i.state)).length + 1

  useEffect(() => {
    onRunning?.(running ? stop : null)
    return () => onRunning?.(null)
  }, [onRunning, running, stop])

  return (
    <div className="space-y-4">
      <p className="text-sm font-medium" role="status">
        {started ? `${done} of ${total} uploaded` : `${total} files`}
      </p>
      <ul aria-label="Files to upload" className="divide-y divide-line text-sm">
        {items.map((item) => (
          <li key={item.id} data-state={item.state} className="space-y-1 py-2">
            <div className="flex items-center gap-3">
              <span className="min-w-0 flex-1 truncate font-mono" title={item.file.name}>
                {item.file.name}
              </span>
              <span className="shrink-0 text-xs text-muted">{fileSize(item.file.size)}</span>
              <span className="flex shrink-0 justify-end">
                <State
                  item={item}
                  running={running}
                  onRetry={() => queue.retry([item.id])}
                  onOpen={onDone}
                />
              </span>
            </div>
            {item.error && <p className="text-critical">{item.error}</p>}
          </li>
        ))}
      </ul>
      {!started && <ProjectField id="upload-project" state={project} />}
      <div className="space-y-1 text-sm text-muted">
        <p>{DELETED_NOTE}</p>
        <p>{limitNote}</p>
      </div>
      <div className="flex items-center justify-between gap-2">
        <div>
          {!started && (
            <Button type="button" variant="ghost" onClick={onBack}>
              Choose other files
            </Button>
          )}
        </div>
        <div className="flex items-center gap-2">
          {!running && failed.length > 1 && (
            <Button
              type="button"
              variant="secondary"
              onClick={() => queue.retry(failed.map((i) => i.id))}
            >
              <RotateCw /> Retry the {failed.length} that failed
            </Button>
          )}
          {!started ? (
            <Button type="button" onClick={() => void queue.start()}>
              <UploadIcon /> Upload {total} files
            </Button>
          ) : (
            <Button type="button" variant="secondary" disabled={running} onClick={onDone}>
              {running ? `Uploading ${Math.min(at, total)} of ${total}` : 'Close'}
            </Button>
          )}
        </div>
      </div>
    </div>
  )
}
