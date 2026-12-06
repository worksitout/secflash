// UploadDrop: the place a file goes to be uploaded. It is one real button: click, Enter or Space
// opens the file picker, and a file can be dropped on it. Once a file is picked it shows the
// file's name and size; while it uploads, a progress bar; and any refusal (too big, wrong type)
// as an alert tied to the button. With `onFiles` it takes several files at once, picked or
// dropped, and hands them over together. The file itself stays with the caller (UploadForm).
// Uses: lucide-react, api/uploads (fileSize), lib/utils. Used by: UploadForm.
import { FileArchive, Smartphone, Upload } from 'lucide-react'
import { useId, useRef, useState } from 'react'
import { fileSize, type UploadWanted } from '@/api/uploads'
import { cn } from '@/lib/utils'

const ACCEPT: Record<UploadWanted, string> = {
  repo_zip: '.zip,application/zip',
  build: '.apk,.ipa,application/vnd.android.package-archive',
}
const ASK_MANY = 'Drop the repo’s .zip here, or several, or choose files'
const ASK: Record<UploadWanted, string> = {
  repo_zip: 'Drop the repo’s .zip here, or choose a file',
  build: 'Drop an .apk or .ipa here, or choose a file',
}

export function UploadDrop({
  kind,
  file,
  onFile,
  onFiles,
  error,
  progress,
  disabled,
  maxMb,
}: {
  kind: UploadWanted
  file: File | null
  onFile: (file: File) => void
  /** Several files at once are allowed, and come here together (one still goes to onFile). */
  onFiles?: (files: File[]) => void
  error?: string
  /** 0 to 1 while the file is being sent; null otherwise. */
  progress: number | null
  disabled?: boolean
  maxMb?: number
}) {
  const input = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  const id = useId()
  const Icon = file ? (kind === 'build' ? Smartphone : FileArchive) : Upload
  const pct = progress === null ? null : Math.round(progress * 100)
  const take = (list: FileList | null | undefined) => {
    const picked = [...(list ?? [])]
    if (picked.length > 1 && onFiles) onFiles(picked)
    else if (picked[0]) onFile(picked[0])
  }

  return (
    <div className="space-y-2">
      <input
        ref={input}
        type="file"
        accept={ACCEPT[kind]}
        multiple={Boolean(onFiles)}
        className="sr-only"
        tabIndex={-1}
        aria-hidden
        disabled={disabled}
        onChange={(e) => {
          take(e.target.files)
          e.target.value = '' // the same file can be picked again after a refusal
        }}
      />
      <button
        type="button"
        disabled={disabled}
        aria-describedby={error ? `${id}-error` : undefined}
        aria-invalid={error ? true : undefined}
        onClick={() => input.current?.click()}
        onDragOver={(e) => {
          e.preventDefault()
          if (!disabled) setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          if (!disabled) take(e.dataTransfer.files)
        }}
        className={cn(
          'flex w-full items-center gap-3 rounded-md border border-dashed border-field-line bg-field px-4 py-4 text-left text-sm',
          'focus-visible:outline-2 focus-visible:outline-focus',
          disabled ? 'cursor-not-allowed opacity-60' : 'cursor-pointer hover:border-muted',
          over && 'border-fg bg-hover',
          error && 'border-critical',
        )}
      >
        <Icon className="size-5 shrink-0 text-muted" aria-hidden />
        <span className="min-w-0 flex-1">
          {file ? (
            <>
              <span className="block truncate font-mono text-fg">{file.name}</span>
              <span className="block text-xs text-muted">{fileSize(file.size)}</span>
            </>
          ) : (
            <>
              <span className="block text-fg">{onFiles ? ASK_MANY : ASK[kind]}</span>
              {maxMb !== undefined && (
                <span className="block text-xs text-muted">{`Up to ${maxMb} MB`}</span>
              )}
            </>
          )}
        </span>
        {file && !disabled && <span className="shrink-0 text-xs text-muted">Choose another</span>}
      </button>
      {pct !== null && (
        <div className="space-y-1">
          <div
            role="progressbar"
            aria-label="Uploading"
            aria-valuenow={pct}
            aria-valuemin={0}
            aria-valuemax={100}
            className="h-1.5 overflow-hidden rounded-full bg-track"
          >
            <div className="h-full rounded-full bg-fg" style={{ width: `${pct}%` }} />
          </div>
          <p className="text-xs text-muted" aria-live="polite">
            {pct < 100 ? `Uploading: ${pct}%` : 'Uploaded. Checking the file.'}
          </p>
        </div>
      )}
      {error && (
        <p id={`${id}-error`} role="alert" className="text-sm text-critical">
          {error}
        </p>
      )}
    </div>
  )
}
