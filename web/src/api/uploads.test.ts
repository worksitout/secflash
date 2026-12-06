// Tests for sending an upload: a small file goes in one request as before; a file over 50 MB
// opens an upload and goes in parts, each from the byte the server has reached, with progress
// counted over the whole file; a refused part stops the upload on the server and gives the
// server's words.
// Uses: vitest, a stand-in XMLHttpRequest, api/uploads. Used by: `pnpm test`.
import { ApiError } from './client'
import { PART_BYTES, sendUpload } from './uploads'

const MB = 1024 * 1024
type Sent = { method: string; url: string; size: number | null }
type Answer = { status: number; body: unknown }

let sent: Sent[] = []
let answer: (req: Sent) => Answer = () => ({ status: 500, body: {} })

class FakeXhr {
  upload: { onprogress: ((e: object) => void) | null } = { onprogress: null }
  onload: (() => void) | null = null
  onerror: (() => void) | null = null
  onabort: (() => void) | null = null
  status = 0
  responseText = ''
  private method = ''
  private url = ''
  open(method: string, url: string) {
    this.method = method
    this.url = url
  }
  setRequestHeader() {}
  send(body: { size: number } | null) {
    const req = { method: this.method, url: this.url, size: body ? body.size : null }
    sent.push(req)
    if (body) this.upload.onprogress?.({ lengthComputable: true, loaded: body.size })
    const { status, body: json } = answer(req)
    this.status = status
    this.responseText = JSON.stringify(json)
    queueMicrotask(() => this.onload?.())
  }
}

/** A file of a given size that holds no bytes: only its size and slices matter here. */
function fakeFile(size: number): File {
  return {
    name: 'shop-main.zip',
    size,
    slice: (from: number, to: number) => ({ size: Math.min(to, size) - from }),
  } as unknown as File
}

const UPLOAD = { id: 7, app_id: 3, scan_id: 9, kind: 'repo_zip', state: 'stored' }

describe('sendUpload', () => {
  beforeEach(() => {
    sent = []
    vi.stubGlobal('XMLHttpRequest', FakeXhr)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('sends a small file in one request', async () => {
    answer = () => ({ status: 201, body: UPLOAD })
    const progress = vi.fn()
    const out = await sendUpload({
      file: fakeFile(PART_BYTES),
      kind: 'repo_zip',
      name: 'Shop',
      onProgress: progress,
    })
    expect(out).toEqual(UPLOAD)
    expect(sent).toEqual([
      {
        method: 'POST',
        url: '/api/uploads?kind=repo_zip&filename=shop-main.zip&name=Shop',
        size: PART_BYTES,
      },
    ])
    expect(progress).toHaveBeenLastCalledWith(PART_BYTES, PART_BYTES)
  })

  it('sends a large file in parts, each well under 100 MB', async () => {
    const size = 120 * MB
    let received = 0
    answer = (req) => {
      if (req.method === 'POST')
        return { status: 201, body: { upload_id: 'a'.repeat(32), part_bytes: PART_BYTES } }
      received += req.size ?? 0
      return received < size
        ? { status: 200, body: { received, upload: null } }
        : { status: 201, body: { received, upload: UPLOAD } }
    }
    const progress = vi.fn()
    const out = await sendUpload({
      file: fakeFile(size),
      kind: 'build',
      appId: 3,
      onProgress: progress,
    })
    expect(out).toEqual(UPLOAD)
    const base = `/api/uploads/parts/${'a'.repeat(32)}`
    expect(sent).toEqual([
      {
        method: 'POST',
        url: `/api/uploads/parts?kind=build&filename=shop-main.zip&app_id=3&size=${size}`,
        size: null,
      },
      { method: 'PUT', url: `${base}?offset=0`, size: 50 * MB },
      { method: 'PUT', url: `${base}?offset=${50 * MB}`, size: 50 * MB },
      { method: 'PUT', url: `${base}?offset=${100 * MB}`, size: 20 * MB },
    ])
    // One figure for the whole file, never back to zero between parts.
    expect(progress.mock.calls).toEqual([
      [50 * MB, size],
      [100 * MB, size],
      [size, size],
    ])
  })

  it('stops the upload on the server when a part is refused, and says why', async () => {
    answer = (req) => {
      if (req.method === 'POST')
        return { status: 201, body: { upload_id: 'b'.repeat(32), part_bytes: PART_BYTES } }
      if (req.method === 'DELETE') return { status: 204, body: null }
      return req.url.endsWith('offset=0')
        ? { status: 200, body: { received: 50 * MB, upload: null } }
        : { status: 400, body: { detail: 'This zip is damaged.' } }
    }
    const failed = await sendUpload({ file: fakeFile(60 * MB), kind: 'repo_zip' }).catch(
      (e: unknown) => e,
    )
    expect(failed).toBeInstanceOf(ApiError)
    expect((failed as ApiError).message).toBe('This zip is damaged.')
    expect(sent.map((s) => s.method)).toEqual(['POST', 'PUT', 'PUT', 'DELETE'])
    expect(sent[3].url).toBe(`/api/uploads/parts/${'b'.repeat(32)}`)
  })

  it('gives the refusal from the start and sends no part', async () => {
    answer = () => ({ status: 413, body: { detail: 'This file is larger than 200 MB.' } })
    await expect(sendUpload({ file: fakeFile(300 * MB), kind: 'repo_zip' })).rejects.toThrow(
      'larger than 200 MB',
    )
    expect(sent).toHaveLength(1)
  })
})
