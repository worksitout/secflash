// Uploading a file to scan (a repo zip or a mobile build file) and reading an app's uploads.
// sendUpload posts the file as the raw request body with XMLHttpRequest, the only way a browser
// reports how much has been sent; a file over PART_BYTES goes up in parts, one request each (a
// proxy in front may refuse a request body over 100 MB), with one progress figure for the whole
// file. The demo build has no server, so there it goes through fetch, which the demo answers.
// An upload can be stopped (`signal`): the request is aborted, and one in parts is dropped on the
// server too. checkFile says, before anything is sent, what the server would refuse
// anyway: a file over the size cap, or one that doesn't start like a zip. askRoom asks the server,
// also before anything is sent, whether a file of that size fits now, later or never.
// Uses: @tanstack/react-query, src/api/client, src/api/hooks (useRefreshAll).
// Used by: components/UploadForm, components/UploadBatch (useUploadQueue), pages/app/UploadsBlock.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, call } from './client'
import { useRefreshAll } from './hooks'
import type { components } from './schema'

export type Upload = components['schemas']['UploadOut']
type PartsStarted = components['schemas']['PartsStarted']
type PartOut = components['schemas']['PartOut']
/** Whether a file fits: now, later (waiting for a slot or for disk space) or never, and why. */
export type UploadRoom = components['schemas']['RoomOut']
/** What the person says the file is; the server decides the exact kind from its content. */
export type UploadWanted = 'repo_zip' | 'build'

export const DELETED_NOTE = 'The file is deleted when its scan ends. Only the findings are kept.'
const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04]
const MB = 1024 * 1024
/** A file larger than this is sent in parts of this size (the server names the size to use). */
export const PART_BYTES = 50 * MB

export interface UploadArgs {
  file: File
  kind: UploadWanted
  /** A newer file for this app; without it a new app is made. */
  appId?: number
  name?: string
  projectId?: number | null
  onProgress?: (sent: number, total: number) => void
  /** Aborting it stops the upload. */
  signal?: AbortSignal
}

const STOPPED = 'The upload was stopped.'

/** "shop-main" from "shop-main.zip". */
export function stemOf(filename: string): string {
  return filename.replace(/\.(zip|apk|ipa)$/i, '')
}

/** "12.4 MB", "340 KB". */
export function fileSize(bytes: number): string {
  if (bytes >= MB) return `${(bytes / MB).toFixed(bytes >= 10 * MB ? 0 : 1)} MB`
  return `${Math.max(1, Math.round(bytes / 1024))} KB`
}

/** Why this file can't be uploaded, or null. `maxMb` comes from GET /api/limits. */
export async function checkFile(file: File, maxMb: number | undefined): Promise<string | null> {
  if (file.size === 0) return 'This file is empty.'
  if (maxMb !== undefined && file.size > maxMb * MB) {
    return `This file is ${fileSize(file.size)}. The most one upload may be is ${maxMb} MB.`
  }
  const head = new Uint8Array(await file.slice(0, 4).arrayBuffer())
  if (!ZIP_MAGIC.every((byte, i) => head[i] === byte)) {
    return 'This file is not a zip archive. A repo goes in as a .zip; a build is an .apk or .ipa.'
  }
  return null
}

/** Asks the server whether a file of `size` bytes fits. Sends nothing of the file. */
export const askRoom = (size: number, signal?: AbortSignal): Promise<UploadRoom> =>
  call(api.GET('/api/uploads/room', { params: { query: { size } }, signal }))

function query({ file, kind, appId, name, projectId }: UploadArgs): URLSearchParams {
  const q = new URLSearchParams({ kind, filename: file.name })
  if (appId !== undefined) q.set('app_id', String(appId))
  if (name) q.set('name', name)
  if (projectId != null) q.set('project_id', String(projectId))
  return q
}

const uploadUrl = (args: UploadArgs) => `/api/uploads?${query(args).toString()}`

function parse(text: string): { detail?: unknown } | undefined {
  try {
    return JSON.parse(text) as { detail?: unknown }
  } catch {
    return undefined
  }
}

async function viaFetch(args: UploadArgs): Promise<Upload> {
  const response = await fetch(uploadUrl(args), {
    method: 'POST',
    body: args.file,
    headers: { 'X-SecFlash': '1' },
    signal: args.signal,
  })
  const body = parse(await response.text())
  if (!response.ok) throw new ApiError(response.status, body?.detail, body)
  return body as Upload
}

/** One request with XMLHttpRequest; `onSent` hears how many bytes of `body` have gone. */
function request<T>(
  method: string,
  url: string,
  body?: Blob,
  onSent?: (sent: number) => void,
  signal?: AbortSignal,
): Promise<T> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new ApiError(0, STOPPED))
      return
    }
    const xhr = new XMLHttpRequest()
    signal?.addEventListener('abort', () => xhr.abort(), { once: true })
    xhr.open(method, url)
    xhr.setRequestHeader('X-SecFlash', '1')
    if (body) xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onSent?.(e.loaded)
    }
    xhr.onload = () => {
      const answer = parse(xhr.responseText)
      if (xhr.status >= 200 && xhr.status < 300) resolve(answer as T)
      else reject(new ApiError(xhr.status, answer?.detail, answer))
    }
    // A server that refuses a file while it is still arriving closes the connection.
    xhr.onerror = () =>
      reject(
        new ApiError(0, 'The upload was cut off. Check the file’s size and type, then try again.'),
      )
    xhr.onabort = () => reject(new ApiError(0, STOPPED))
    xhr.send(body ?? null)
  })
}

/** The file in several requests: open an upload, send each part from the byte the server has
 * reached, and get the upload back with the last one. A failure stops the upload on the server
 * too, so its temporary file goes at once. */
async function sendInParts(args: UploadArgs): Promise<Upload> {
  const { file } = args
  const q = query(args)
  q.set('size', String(file.size))
  const started = await request<PartsStarted>(
    'POST',
    `/api/uploads/parts?${q.toString()}`,
    undefined,
    undefined,
    args.signal,
  )
  const url = `/api/uploads/parts/${started.upload_id}`
  const step = started.part_bytes > 0 ? started.part_bytes : PART_BYTES
  try {
    let offset = 0
    while (offset < file.size) {
      const from = offset
      const part = await request<PartOut>(
        'PUT',
        `${url}?offset=${from}`,
        file.slice(from, from + step),
        (sent) => args.onProgress?.(from + sent, file.size),
        args.signal,
      )
      if (part.upload) return part.upload
      if (part.received <= from) break
      offset = part.received
    }
    throw new ApiError(0, 'The upload did not finish. Try again.')
  } catch (e) {
    void request('DELETE', url).catch(() => undefined)
    throw e
  }
}

export function sendUpload(args: UploadArgs): Promise<Upload> {
  if (import.meta.env.MODE === 'demo') return viaFetch(args)
  if (args.file.size > PART_BYTES) return sendInParts(args)
  return request<Upload>(
    'POST',
    uploadUrl(args),
    args.file,
    (sent) => args.onProgress?.(sent, args.file.size),
    args.signal,
  )
}

export function useSendUpload() {
  const refresh = useRefreshAll()
  const qc = useQueryClient()
  return useMutation({
    mutationFn: sendUpload,
    onSuccess: () => {
      refresh()
      void qc.invalidateQueries({ queryKey: ['uploads'] })
    },
  })
}

/** An app's newest uploads. Asked again every few seconds while one waits for its scan. */
export const useAppUploads = (appId: number) =>
  useQuery({
    queryKey: ['uploads', appId],
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/uploads', { params: { path: { app_id: appId } } })),
    refetchInterval: (query) =>
      (query.state.data ?? []).some((u) => u.state === 'stored') ? 5000 : false,
  })
