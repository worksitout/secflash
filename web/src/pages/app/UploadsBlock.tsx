// App settings → Scanning → "Uploaded files": upload a newer repo zip or mobile build for this
// app (UploadPicker), and the list of what was uploaded before: name, kind, size, when, and what
// became of the file (waiting, or deleted after its scan). Under it, the Supabase and Firebase
// addresses the newest build named, listed so the owner can add one as the app's backend;
// nothing is scanned from here. Any signed-in person may upload, like starting a report.
// Uses: api/uploads, hooks (useAppResults), UploadForm (UploadPicker), Ago, settingsLayout.
// Used by: AppSettingsPage.
import { Link } from 'react-router'
import { useAppResults } from '@/api/hooks'
import type { App } from '@/api/types'
import { fileSize, type Upload, useAppUploads } from '@/api/uploads'
import { Ago } from '@/components/Ago'
import { UploadPicker } from '@/components/UploadForm'
import { SettingsBlock } from './settingsLayout'

const KIND: Record<string, string> = {
  repo_zip: 'Repo zip',
  apk: 'Android build',
  ipa: 'iOS build',
}
const STATE: Record<string, string> = {
  stored: 'Waiting for its scan',
  scanned: 'Scanned, file deleted',
  failed: 'Scan failed or cancelled, file deleted',
  expired: 'Never scanned, file deleted after 24 hours',
}

interface Backend {
  kind: string
  address: string
  seen_in: string
}

function backendsOf(data: unknown): Backend[] {
  const list = (data as { backends?: unknown } | null)?.backends
  return Array.isArray(list) ? (list as Backend[]) : []
}

function UploadRow({ upload }: { upload: Upload }) {
  return (
    <li className="flex items-baseline justify-between gap-4 py-2 text-sm">
      <span className="min-w-0">
        <span className="block truncate font-mono text-fg">{upload.filename}</span>
        <span className="block text-xs text-muted">
          {`${KIND[upload.kind] ?? upload.kind}, ${fileSize(upload.size_bytes)}, `}
          <Ago iso={upload.created_at} />
        </span>
      </span>
      <span className="shrink-0 text-right text-xs text-muted">
        {STATE[upload.state] ?? upload.state}
        {upload.scan_id != null && (
          <Link to={`/reports/${upload.scan_id}`} className="ml-2 underline underline-offset-2">
            Report
          </Link>
        )}
      </span>
    </li>
  )
}

export function UploadsBlock({ app }: { app: App }) {
  const uploads = useAppUploads(app.id)
  const results = useAppResults(app.id)
  const build = results.data?.find((r) => r.source === 'build_check')
  const backends = backendsOf(build?.data)
  const waiting = (uploads.data ?? []).some((u) => u.state === 'stored')

  return (
    <SettingsBlock id="uploads" title="Uploaded files">
      {waiting ? (
        <p className="text-sm">
          A file is waiting for its scan. Another one can be uploaded when that scan has ended. The
          file is deleted then; only the findings are kept.
        </p>
      ) : (
        <UploadPicker app={app} />
      )}
      {(uploads.data?.length ?? 0) > 0 && (
        <div>
          <h4 className="text-xs font-medium text-muted">Uploaded before</h4>
          <ul className="divide-y divide-line">
            {uploads.data?.map((u) => (
              <UploadRow key={u.id} upload={u} />
            ))}
          </ul>
        </div>
      )}
      {backends.length > 0 && (
        <div>
          <h4 className="text-xs font-medium text-muted">Backends named in the newest build</h4>
          <ul className="divide-y divide-line">
            {backends.map((b) => (
              <li
                key={b.address}
                className="flex items-baseline justify-between gap-4 py-2 text-sm"
              >
                <span className="truncate font-mono text-fg">{b.address}</span>
                <span className="shrink-0 text-xs text-muted">
                  {`${b.kind === 'supabase' ? 'Supabase' : 'Firebase'}, in ${b.seen_in}`}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </SettingsBlock>
  )
}
