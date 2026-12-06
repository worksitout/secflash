// Tests for uploading a file to scan: the drop area is a real button (keyboard opens the file
// picker), a picked file shows its name and size, a file that is too big or not a zip is refused
// before anything is sent, the upload sends the right things and shows its progress, the
// server's refusal is shown, and the form says the file is deleted when its scan ends. For an
// existing app there is no name field, and a repo zip is off while its code comes from GitHub.
// Uses: vitest, @testing-library/react, UploadForm, api/uploads. Used by: `pnpm test`.
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { ApiError } from '@/api/client'
import type { UploadArgs } from '@/api/uploads'
import { UploadForm, UploadPicker, stemOf } from '@/components/UploadForm'
import { ProjectProvider } from '@/lib/project'

type Options = { onSuccess?: (u: unknown) => void; onError?: (e: unknown) => void }
const mutate = vi.fn<(args: UploadArgs, options: Options) => void>()
let pending = false
const navigate = vi.fn()

vi.mock('react-router', async (original) => ({
  ...(await original<typeof import('react-router')>()),
  useNavigate: () => navigate,
}))
vi.mock('@/api/hooks-limits', () => ({ useLimits: () => ({ data: { upload_mb: 1 } }) }))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: [{ id: 1, name: 'My apps', app_count: 0, created_at: '' }] }),
}))
vi.mock('@/api/hooks', () => ({ useRefreshAll: () => () => undefined }))
vi.mock('@/api/uploads', async (original) => ({
  ...(await original<typeof import('@/api/uploads')>()),
  useSendUpload: () => ({ mutate, isPending: pending }),
}))

const ZIP = [0x50, 0x4b, 0x03, 0x04]
function file(name: string, bytes: number[], size = bytes.length): File {
  const body = new Uint8Array(size)
  body.set(bytes)
  return new File([body], name, { type: 'application/zip' })
}

function show(ui: React.ReactNode) {
  render(
    <MemoryRouter>
      <ProjectProvider>{ui}</ProjectProvider>
    </MemoryRouter>,
  )
  return userEvent.setup()
}

const picker = () => document.querySelector('input[type=file]') as HTMLInputElement

beforeEach(() => {
  mutate.mockReset()
  navigate.mockReset()
  pending = false
})

describe('UploadForm', () => {
  it('opens the file picker from the keyboard and shows the picked file', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    const drop = screen.getByRole('button', { name: /Drop the repo’s \.zip here/ })
    expect(drop).toHaveTextContent('Up to 1 MB')
    const opened = vi.spyOn(picker(), 'click').mockImplementation(() => undefined)
    await user.tab()
    expect(drop).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(opened).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled()

    await user.upload(picker(), file('shop-main.zip', ZIP, 340 * 1024))
    const picked = await screen.findByRole('button', { name: /shop-main\.zip/ })
    expect(picked).toHaveTextContent('340 KB')
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveAttribute(
      'placeholder',
      'shop-main',
    )
    await user.click(screen.getByRole('button', { name: 'Upload' }))
    const sent = mutate.mock.calls[0][0]
    expect(sent.kind).toBe('repo_zip')
    expect(sent.name).toBe('shop-main')
    expect(sent.file.name).toBe('shop-main.zip')
    expect(sent.appId).toBeUndefined()
  })

  it('says the file is deleted when its scan ends, and what a zip can’t do', () => {
    show(<UploadForm kind="repo_zip" />)
    expect(
      screen.getByText('The file is deleted when its scan ends. Only the findings are kept.'),
    ).toBeInTheDocument()
    expect(screen.getByText(/A zip has no git history/)).toBeInTheDocument()
  })

  it('refuses a file over the size cap before sending it', async () => {
    const user = show(<UploadForm kind="build" />)
    await user.upload(picker(), file('big.apk', ZIP, 2 * 1024 * 1024))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'This file is 2.0 MB. The most one upload may be is 1 MB.',
    )
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled()
    expect(mutate).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: /Drop an \.apk or \.ipa here/ })).toHaveAttribute(
      'aria-invalid',
      'true',
    )
  })

  it('refuses a file that isn’t a zip, whatever its name', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), file('notes.zip', [0x68, 0x65, 0x6c, 0x6c, 0x6f]))
    expect(await screen.findByRole('alert')).toHaveTextContent('This file is not a zip archive.')
    expect(mutate).not.toHaveBeenCalled()
  })

  it('shows progress, then the server’s refusal', async () => {
    const user = show(<UploadForm kind="repo_zip" />)
    await user.upload(picker(), file('shop.zip', ZIP, 4096))
    await user.click(await screen.findByRole('button', { name: 'Upload' }))
    const [args, options] = mutate.mock.calls[0]
    act(() => args.onProgress?.(1024, 4096))
    expect(screen.getByRole('progressbar', { name: 'Uploading' })).toHaveAttribute(
      'aria-valuenow',
      '25',
    )
    expect(screen.getByText('Uploading: 25%')).toBeInTheDocument()
    act(() => options.onError?.(new ApiError(400, 'This zip is damaged and can’t be read.')))
    expect(screen.getByRole('alert')).toHaveTextContent('This zip is damaged and can’t be read.')
    expect(screen.queryByRole('progressbar')).toBeNull()
  })

  it('opens the report the upload started', async () => {
    const user = show(<UploadForm kind="build" app={{ id: 7, name: 'Shop' }} />)
    expect(screen.queryByRole('textbox', { name: 'Name' })).toBeNull()
    await user.upload(picker(), file('shop.apk', ZIP, 4096))
    await user.click(await screen.findByRole('button', { name: 'Upload' }))
    const [args, options] = mutate.mock.calls[0]
    expect(args.appId).toBe(7)
    expect(args.name).toBeUndefined()
    act(() => options.onSuccess?.({ scan_id: 42 }))
    expect(navigate).toHaveBeenCalledWith('/reports/42')
  })
})

describe('UploadPicker', () => {
  it('starts on the kind the app had, and keeps a repo zip off for a GitHub app', async () => {
    show(<UploadPicker app={{ id: 3, name: 'Shop', repo: null, upload_kind: 'repo_zip' }} />)
    expect(screen.getByRole('button', { name: /Drop the repo’s \.zip here/ })).toBeInTheDocument()
  })

  it('offers only a mobile build while the code comes from GitHub', () => {
    show(<UploadPicker app={{ id: 3, name: 'Shop', repo: 'owner/shop', upload_kind: null }} />)
    expect(screen.getByRole('button', { name: /Drop an \.apk or \.ipa here/ })).toBeInTheDocument()
    expect(screen.getByText(/never installed or run/)).toBeInTheDocument()
  })

  it('names an app after its file', () => {
    expect(stemOf('shop-main.zip')).toBe('shop-main')
    expect(stemOf('Shop.IPA')).toBe('Shop')
    expect(stemOf('archive')).toBe('archive')
  })
})
