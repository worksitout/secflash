// Tests for uploading several repo zips from the Add app pop-up: they go up in order and never
// two at once, each named after its file; one failing in the middle leaves the others done and can
// be retried; a file that isn't a zip isn't sent; a file the server has no room for waits for a
// slot and is sent again; the server is asked for room before each file, and one it can never
// take is not sent and says why, one it can't take yet waits; a single file works as before; and
// closing the pop-up while files are going asks first, then stops the one being sent and leaves the rest.
// Uses: vitest, @testing-library/react, UploadForm, AddAppDialog, api/uploads. Used by: `pnpm test`.
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { ApiError } from '@/api/client'
import type { UploadArgs, UploadRoom } from '@/api/uploads'
import { AddAppButton } from '@/components/AddAppDialog'
import { UploadForm } from '@/components/UploadForm'
import { HOLD } from '@/components/useUploadQueue'
import { ProjectProvider } from '@/lib/project'

interface Sent {
  args: UploadArgs
  finish: (appId: number) => void
  fail: (reason: string, status?: number) => void
}
let sent: Sent[] = []
let active = 0
let most = 0
const mutate = vi.fn()
const ROOM: UploadRoom = { fits: 'now', waits_for: null, reason: '' }
const askRoom = vi.fn((_size: number, _signal?: AbortSignal) => Promise.resolve(ROOM))
const mutateAsync = (args: UploadArgs) =>
  new Promise((resolve, reject) => {
    active += 1
    most = Math.max(most, active)
    const settle = (then: () => void) => {
      active -= 1
      then()
    }
    args.signal?.addEventListener('abort', () =>
      settle(() => reject(new ApiError(0, 'The upload was stopped.'))),
    )
    sent.push({
      args,
      finish: (appId) => settle(() => resolve({ id: appId, app_id: appId, scan_id: appId })),
      fail: (reason, status = 422) => settle(() => reject(new ApiError(status, reason))),
    })
  })

vi.mock('@/components/AdminOnly', () => ({ useIsAdmin: () => true }))
vi.mock('@/api/hooks-limits', () => ({ useLimits: () => ({ data: { upload_mb: 1 } }) }))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: [{ id: 1, name: 'My apps', app_count: 0, created_at: '' }] }),
  useGithubRepos: () => ({ data: [], isLoading: false }),
}))
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({ isLoading: false, data: { secrets_set: {} } }),
  useSaveSettings: () => ({ mutateAsync: vi.fn() }),
  useIntegrationTest: () => ({ mutateAsync: vi.fn() }),
}))
vi.mock('@/api/hooks', () => ({
  useAddApp: () => ({ mutate: vi.fn(), isPending: false }),
  useRefreshAll: () => () => undefined,
}))
vi.mock('@/api/uploads', async (original) => ({
  ...(await original<typeof import('@/api/uploads')>()),
  useSendUpload: () => ({ mutate, mutateAsync, isPending: false }),
  askRoom: (size: number, signal?: AbortSignal) => askRoom(size, signal),
}))

const ZIP = [0x50, 0x4b, 0x03, 0x04]
const zip = (name: string, bytes = ZIP) =>
  new File([new Uint8Array([...bytes, 1, 2, 3])], name, { type: 'application/zip' })

function show(ui: React.ReactNode) {
  render(
    <MemoryRouter>
      <ProjectProvider>{ui}</ProjectProvider>
    </MemoryRouter>,
  )
  return userEvent.setup()
}

const picker = () => document.querySelector('input[type=file]') as HTMLInputElement
const rows = () =>
  within(screen.getByRole('list', { name: 'Files to upload' })).getAllByRole('listitem')
const states = () => rows().map((r) => r.getAttribute('data-state'))
const names = () => sent.map((s) => s.args.file.name)
/** Settle one upload and let the queue move on. */
const settle = async (then: () => void) => {
  await act(async () => {
    then()
    await Promise.resolve()
  })
}

const hold = { ...HOLD }

beforeEach(() => {
  Object.assign(HOLD, hold)
  sent = []
  active = 0
  most = 0
  mutate.mockReset()
  askRoom.mockReset()
  askRoom.mockImplementation(() => Promise.resolve(ROOM))
})

describe('several zips', () => {
  it('uploads three files in order, one at a time, each its own app named after its file', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    expect(picker()).toHaveAttribute('multiple')
    await user.upload(picker(), [zip('shop.zip'), zip('blog.zip'), zip('notes.zip')])
    expect(screen.getByRole('status')).toHaveTextContent('3 files')
    expect(rows().map((r) => r.textContent)).toEqual([
      expect.stringContaining('shop.zip'),
      expect.stringContaining('blog.zip'),
      expect.stringContaining('notes.zip'),
    ])
    expect(screen.queryByRole('textbox', { name: 'Name' })).toBeNull()
    expect(sent).toHaveLength(0)

    await user.click(screen.getByRole('button', { name: 'Upload 3 files' }))
    await waitFor(() => expect(names()).toEqual(['shop.zip']))
    expect(states()).toEqual(['uploading', 'waiting', 'waiting'])
    expect(screen.getByRole('status')).toHaveTextContent('0 of 3 uploaded')
    expect(screen.getByRole('button', { name: 'Uploading 1 of 3' })).toBeDisabled()
    expect(sent[0].args).toMatchObject({ kind: 'repo_zip', name: 'shop', projectId: 1 })
    expect(sent[0].args.appId).toBeUndefined()

    act(() => sent[0].args.onProgress?.(40, 100))
    expect(within(rows()[0]).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '40')

    await settle(() => sent[0].finish(11))
    await waitFor(() => expect(names()).toEqual(['shop.zip', 'blog.zip']))
    expect(states()).toEqual(['done', 'uploading', 'waiting'])
    expect(screen.getByRole('status')).toHaveTextContent('1 of 3 uploaded')
    await settle(() => sent[1].finish(12))
    await waitFor(() => expect(names()).toEqual(['shop.zip', 'blog.zip', 'notes.zip']))
    await settle(() => sent[2].finish(13))
    await waitFor(() => expect(states()).toEqual(['done', 'done', 'done']))

    expect(most).toBe(1)
    expect(sent.map((s) => s.args.name)).toEqual(['shop', 'blog', 'notes'])
    expect(screen.getByRole('status')).toHaveTextContent('3 of 3 uploaded')
    expect(
      screen.getAllByRole('link', { name: /Open app/ }).map((a) => a.getAttribute('href')),
    ).toEqual(['/apps/11/overview', '/apps/12/overview', '/apps/13/overview'])
    expect(screen.getByRole('button', { name: 'Close' })).toBeEnabled()
    expect(mutate).not.toHaveBeenCalled()
  })

  it('goes on after a failure in the middle, and the failed one can be retried', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), [zip('shop.zip'), zip('blog.zip'), zip('notes.zip')])
    await user.click(screen.getByRole('button', { name: 'Upload 3 files' }))
    await waitFor(() => expect(sent).toHaveLength(1))
    await settle(() => sent[0].finish(11))
    await waitFor(() => expect(sent).toHaveLength(2))
    await settle(() => sent[1].fail('This zip has no code in it.'))
    await waitFor(() => expect(sent).toHaveLength(3))
    expect(states()).toEqual(['done', 'failed', 'uploading'])
    await settle(() => sent[2].finish(13))
    await waitFor(() => expect(states()).toEqual(['done', 'failed', 'done']))
    expect(rows()[1]).toHaveTextContent('Failed')
    expect(rows()[1]).toHaveTextContent('This zip has no code in it.')
    expect(screen.getByRole('status')).toHaveTextContent('2 of 3 uploaded')

    await user.click(within(rows()[1]).getByRole('button', { name: /Retry/ }))
    await waitFor(() => expect(names()).toEqual(['shop.zip', 'blog.zip', 'notes.zip', 'blog.zip']))
    expect(states()).toEqual(['done', 'uploading', 'done'])
    await settle(() => sent[3].finish(12))
    await waitFor(() => expect(states()).toEqual(['done', 'done', 'done']))
    expect(rows()[1]).not.toHaveTextContent('This zip has no code in it.')
    expect(most).toBe(1)
  })

  it('doesn’t send a file that isn’t a zip, and sends the rest', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), [zip('notes.zip', [1, 2, 3, 4]), zip('shop.zip')])
    await user.click(screen.getByRole('button', { name: 'Upload 2 files' }))
    await waitFor(() => expect(names()).toEqual(['shop.zip']))
    expect(states()).toEqual(['refused', 'uploading'])
    expect(rows()[0]).toHaveTextContent('Not sent')
    expect(rows()[0]).toHaveTextContent('This file is not a zip archive.')
    expect(within(rows()[0]).queryByRole('button', { name: /Retry/ })).toBeNull()
    await settle(() => sent[0].finish(11))
  })

  it('asks for room before each file: one that never fits says why, one that fits later waits', async () => {
    HOLD.ms = 400
    const never ='This file is too large for this server: its disk holds 10 GB in all.'
    askRoom
      .mockResolvedValueOnce({ fits: 'never', waits_for: null, reason: never })
      .mockResolvedValueOnce({ fits: 'later', waits_for: 'disk', reason: 'Too little free space.' })
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), [zip('huge.zip'), zip('shop.zip')])
    await user.click(screen.getByRole('button', { name: 'Upload 2 files' }))
    await waitFor(() => expect(states()).toEqual(['refused', 'held']))
    expect(rows()[0]).toHaveTextContent('Not sent')
    expect(rows()[0]).toHaveTextContent(never)
    expect(within(rows()[0]).queryByRole('button', { name: /Retry/ })).toBeNull()
    expect(rows()[1]).toHaveTextContent('Waiting for disk space')
    expect(rows()[1]).not.toHaveTextContent('Too little free space.')
    expect(sent).toHaveLength(0) // nothing was sent while there was no room
    expect(askRoom.mock.calls.map(([size]) => size)).toEqual([7, 7])
    await waitFor(() => expect(names()).toEqual(['shop.zip']))
    expect(askRoom).toHaveBeenCalledTimes(3)
    await settle(() => sent[0].finish(11))
    await waitFor(() => expect(states()).toEqual(['refused', 'done']))
  })

  it('shows a file the server has no room for as waiting for a slot, then sends it again', async () => {
    HOLD.ms = 30
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), [zip('shop.zip'), zip('blog.zip')])
    await user.click(screen.getByRole('button', { name: 'Upload 2 files' }))
    await waitFor(() => expect(sent).toHaveLength(1))
    await settle(() => sent[0].finish(11))
    await waitFor(() => expect(sent).toHaveLength(2))
    await settle(() => sent[1].fail('5 uploaded files are already waiting for their scans.', 429))
    expect(states()).toEqual(['done', 'held'])
    expect(rows()[1]).toHaveTextContent('Waiting for a free slot')
    expect(rows()[1]).not.toHaveTextContent('already waiting')
    expect(within(rows()[1]).queryByRole('button', { name: /Retry/ })).toBeNull()
    expect(screen.getByRole('status')).toHaveTextContent('1 of 2 uploaded')
    expect(screen.getByRole('button', { name: 'Uploading 2 of 2' })).toBeDisabled()
    await waitFor(() => expect(names()).toEqual(['shop.zip', 'blog.zip', 'blog.zip']))
    await settle(() => sent[2].finish(12))
    await waitFor(() => expect(states()).toEqual(['done', 'done']))
    expect(most).toBe(1)
  })

  it('goes back to choosing files before the run starts', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), [zip('shop.zip'), zip('blog.zip')])
    await user.click(screen.getByRole('button', { name: 'Choose other files' }))
    expect(screen.getByRole('button', { name: /Drop the repo’s \.zip here/ })).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Files to upload' })).toBeNull()
  })
})

describe('one file, or another kind', () => {
  it('uploads a single zip as before', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), zip('shop-main.zip'))
    await screen.findByRole('button', { name: /shop-main\.zip/ })
    expect(screen.queryByRole('list', { name: 'Files to upload' })).toBeNull()
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveAttribute(
      'placeholder',
      'shop-main',
    )
    await user.click(screen.getByRole('button', { name: 'Upload' }))
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate.mock.calls[0][0]).toMatchObject({ kind: 'repo_zip', name: 'shop-main' })
    expect(sent).toHaveLength(0)
  })

  it('takes one file only for a build and for an app that already exists', () => {
    const { unmount } = render(
      <MemoryRouter>
        <ProjectProvider>
          <UploadForm kind="build" />
        </ProjectProvider>
      </MemoryRouter>,
    )
    expect(picker()).not.toHaveAttribute('multiple')
    unmount()
    show(<UploadForm kind="repo_zip" app={{ id: 4, name: 'shop' }} />)
    expect(picker()).not.toHaveAttribute('multiple')
  })
})

describe('closing the pop-up while files are going', () => {
  async function running() {
    const user = show(<AddAppButton />)
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    await user.click(screen.getByRole('button', { name: /^Repo zip/ }))
    await user.upload(picker(), [zip('shop.zip'), zip('blog.zip'), zip('notes.zip')])
    await user.click(screen.getByRole('button', { name: 'Upload 3 files' }))
    await waitFor(() => expect(sent).toHaveLength(1))
    return user
  }

  it('holds the other rows shut', async () => {
    const user = await running()
    expect(screen.getByRole('button', { name: /^Site only/ })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: /^Repo zip/ }))
    expect(screen.getByRole('list', { name: 'Files to upload' })).toBeInTheDocument()
    await settle(() => sent[0].finish(11))
  })

  it('asks first, and keeps uploading on Cancel', async () => {
    const user = await running()
    await user.keyboard('{Escape}')
    const confirm = await screen.findByRole('dialog', { name: 'Stop the uploads?' })
    await user.click(within(confirm).getByRole('button', { name: 'Cancel' }))
    // The pop-up is still there, with its list, and the file is still going.
    expect(await screen.findByRole('list', { name: 'Files to upload' })).toBeInTheDocument()
    expect(sent[0].args.signal?.aborted).toBe(false)
    await settle(() => sent[0].finish(11))
    await waitFor(() => expect(names()).toEqual(['shop.zip', 'blog.zip']))
  })

  it('stops the file being sent and leaves the rest unsent on Stop and close', async () => {
    const user = await running()
    await user.keyboard('{Escape}')
    const confirm = await screen.findByRole('dialog', { name: 'Stop the uploads?' })
    await user.click(within(confirm).getByRole('button', { name: 'Stop and close' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(sent[0].args.signal?.aborted).toBe(true)
    expect(names()).toEqual(['shop.zip'])
    expect(active).toBe(0)
  })
})
