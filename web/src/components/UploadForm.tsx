// UploadForm: upload a file to scan, a repo as a zip or a mobile build file (.apk or .ipa). For a
// new app it asks for a name (the file's name by default) and the project; for an existing app
// (`app`) it sends a newer file. The file is checked here first (size, zip start), then sent with
// a progress bar; the server's refusal text is shown under the drop area. When the upload is in,
// the report it started opens. It says plainly that the file is deleted when its scan ends and
// what an upload can't do. A new app from a repo zip can take several zips at once: they then go
// up one after another, each its own app (UploadBatch). UploadPicker adds the choice between the
// two kinds for an existing app, and UploadButton opens it in a pop-up.
// Uses: api/uploads, hooks-limits, UploadDrop, UploadBatch, AddAppForm (project picker), ui/input,
// ui/select, ui/button, ui/dialog, sonner.
// Used by: AddAppDialog (new app), NewScanDialog (UploadButton), pages/app/UploadsBlock.
import { Upload } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useLimits } from '@/api/hooks-limits'
import type { App } from '@/api/types'
import { checkFile, DELETED_NOTE, stemOf, type UploadWanted, useSendUpload } from '@/api/uploads'
import { ProjectField, useTargetProject } from '@/components/AddAppForm'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { type OnRunning, UploadBatch } from '@/components/UploadBatch'
import { UploadDrop } from '@/components/UploadDrop'
import { hostName } from '@/lib/repoHost'
import { errorText } from '@/lib/utils'

const LIMITS_OF: Record<UploadWanted, string> = {
  repo_zip:
    'A zip has no git history: keys deleted in earlier commits, scans on new commits and pull request reviews need a GitHub repo.',
  build: 'The build is unpacked and read. It is never installed or run.',
}

export { stemOf }

export function UploadForm({
  kind,
  app,
  onDone,
  onRunning,
  footer,
}: {
  kind: UploadWanted
  /** The app that gets a newer file; without it a new app is made. */
  app?: Pick<App, 'id' | 'name'>
  onDone?: () => void
  /** Several files going up one after another: a way to stop them, or null once they aren't. */
  onRunning?: OnRunning
  /** Extra buttons left of Upload (the pop-up's Back). */
  footer?: React.ReactNode
}) {
  const [file, setFile] = useState<File | null>(null)
  // Several repo zips for new apps: one after another, each its own app.
  const [batch, setBatch] = useState<File[] | null>(null)
  const many = !app && kind === 'repo_zip'
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const [progress, setProgress] = useState<number | null>(null)
  const limits = useLimits()
  const send = useSendUpload()
  const project = useTargetProject()
  const navigate = useNavigate()
  const maxMb = limits.data?.upload_mb

  async function pick(picked: File) {
    const refusal = await checkFile(picked, maxMb)
    setError(refusal ?? '')
    setFile(refusal ? null : picked)
  }

  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!file) {
      setError('Choose a file first.')
      return
    }
    setError('')
    setProgress(0)
    send.mutate(
      {
        file,
        kind,
        appId: app?.id,
        name: app ? undefined : name.trim() || stemOf(file.name),
        projectId: app ? undefined : project.target,
        onProgress: (sent, total) => setProgress(total ? sent / total : 0),
      },
      {
        onSuccess: (upload) => {
          toast.success('Uploaded. The scan has started.')
          onDone?.()
          if (upload.scan_id != null) void navigate(`/reports/${upload.scan_id}`)
        },
        onError: (err) => {
          setProgress(null)
          setError(errorText(err, 'Could not upload this file'))
        },
      },
    )
  }

  if (batch) {
    return (
      <UploadBatch
        files={batch}
        kind={kind}
        limitNote={LIMITS_OF[kind]}
        onDone={onDone}
        onRunning={onRunning}
        onBack={() => setBatch(null)}
      />
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <UploadDrop
        kind={kind}
        file={file}
        onFile={(f) => void pick(f)}
        onFiles={many ? setBatch : undefined}
        error={error}
        progress={progress}
        disabled={send.isPending}
        maxMb={maxMb}
      />
      {!app && (
        <>
          <div className="space-y-1.5">
            <Label htmlFor="upload-name">Name</Label>
            <Input
              id="upload-name"
              placeholder={file ? stemOf(file.name) : 'Name'}
              maxLength={255}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <ProjectField id="upload-project" state={project} />
        </>
      )}
      <div className="space-y-1 text-sm text-muted">
        <p>{DELETED_NOTE}</p>
        <p>{LIMITS_OF[kind]}</p>
      </div>
      <div className="flex items-center justify-between gap-2">
        <div>{footer}</div>
        <Button type="submit" disabled={send.isPending || !file}>
          <Upload /> Upload
        </Button>
      </div>
    </form>
  )
}

/** For an existing app: which kind of file, then the form. A repo zip is off while the app's
 * code comes from GitHub. */
export function UploadPicker({
  app,
  onDone,
}: {
  app: Pick<App, 'id' | 'name' | 'repo' | 'upload_kind'> & { repo_host?: string }
  onDone?: () => void
}) {
  const fromGithub = Boolean(app.repo)
  const start: UploadWanted =
    fromGithub || app.upload_kind === 'apk' || app.upload_kind === 'ipa' ? 'build' : 'repo_zip'
  const [kind, setKind] = useState<UploadWanted>(start)
  return (
    <div className="space-y-4">
      <div className="max-w-xs space-y-1.5">
        <Label htmlFor={`upload-kind-${app.id}`}>Kind of file</Label>
        <Select
          id={`upload-kind-${app.id}`}
          value={kind}
          onValueChange={(v) => setKind(v as UploadWanted)}
          options={[
            {
              value: 'repo_zip',
              label: fromGithub
                ? `Repo zip (this app’s code comes from ${hostName(app)})`
                : 'Repo zip',
              disabled: fromGithub,
            },
            { value: 'build', label: 'Mobile build (.apk or .ipa)' },
          ]}
        />
      </div>
      <UploadForm key={kind} kind={kind} app={app} onDone={onDone} />
    </div>
  )
}

/** "Upload a file": the pop-up with UploadPicker, for an app whose scans start from a file. */
export function UploadButton({
  app,
  disabled,
}: {
  app: Pick<App, 'id' | 'name' | 'repo' | 'upload_kind'>
  disabled?: boolean
}) {
  const [open, setOpen] = useState(false)
  const [seq, setSeq] = useState(0)
  return (
    <>
      <Button
        disabled={disabled}
        onClick={() => {
          setSeq((s) => s + 1)
          setOpen(true)
        }}
      >
        <Upload /> Upload a file
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-lg" aria-describedby={undefined}>
          <div className="space-y-4">
            <DialogTitle>{`Upload a file for ${app.name}`}</DialogTitle>
            <UploadPicker key={seq} app={app} onDone={() => setOpen(false)} />
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
