// Tests for App settings' "Uploaded files" block: it lists what was uploaded with what became of
// each file, offers the upload form unless a file still waits for its scan, and lists the
// backends the newest build named without offering to scan them.
// Uses: vitest, @testing-library/react, UploadsBlock. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import type { Upload } from '@/api/uploads'
import { UploadsBlock } from './UploadsBlock'

let uploads: Upload[] = []
let results: { source: string; data: unknown }[] = []
vi.mock('@/api/uploads', async (original) => ({
  ...(await original<typeof import('@/api/uploads')>()),
  useAppUploads: () => ({ data: uploads }),
}))
vi.mock('@/api/hooks', () => ({ useAppResults: () => ({ data: results }) }))
vi.mock('@/components/UploadForm', () => ({ UploadPicker: () => <div>upload form</div> }))

const app = { id: 3, name: 'Shop', repo: null, upload_kind: 'apk' } as App
const row = (id: number, patch: Partial<Upload>): Upload => ({
  id,
  app_id: 3,
  scan_id: 40 + id,
  kind: 'apk',
  filename: `shop-${id}.apk`,
  size_bytes: 23_400_000,
  sha256: 'a'.repeat(64),
  state: 'scanned',
  created_at: new Date().toISOString(),
  deleted_at: new Date().toISOString(),
  ...patch,
})

function show() {
  render(
    <MemoryRouter>
      <UploadsBlock app={app} />
    </MemoryRouter>,
  )
  return screen.getByRole('group', { name: 'Uploaded files' })
}

beforeEach(() => {
  uploads = []
  results = []
})

describe('UploadsBlock', () => {
  it('offers the upload form and lists earlier files with what became of them', () => {
    uploads = [row(2, {}), row(1, { state: 'failed', kind: 'repo_zip', filename: 'shop.zip' })]
    const block = show()
    expect(within(block).getByText('upload form')).toBeInTheDocument()
    const [newest, older] = within(block).getAllByRole('listitem')
    expect(newest).toHaveTextContent('shop-2.apk')
    expect(newest).toHaveTextContent('Android build, 22 MB')
    expect(newest).toHaveTextContent('Scanned, file deleted')
    expect(within(newest).getByRole('link', { name: 'Report' })).toHaveAttribute(
      'href',
      '/reports/42',
    )
    expect(older).toHaveTextContent('Repo zip')
    expect(older).toHaveTextContent('Scan failed or cancelled, file deleted')
  })

  it('waits while a file is still to be scanned', () => {
    uploads = [row(1, { state: 'stored', deleted_at: null })]
    const block = show()
    expect(within(block).queryByText('upload form')).toBeNull()
    expect(block).toHaveTextContent('A file is waiting for its scan.')
    expect(block).toHaveTextContent('Waiting for its scan')
  })

  it('lists the backends the newest build named, with nothing to press', () => {
    results = [
      {
        source: 'build_check',
        data: {
          backends: [
            { kind: 'supabase', address: 'https://abcd.supabase.co', seen_in: 'classes.dex' },
            { kind: 'firebase', address: 'https://shop.firebaseio.com', seen_in: 'classes.dex' },
          ],
        },
      },
    ]
    const block = show()
    expect(block).toHaveTextContent('Backends named in the newest build')
    expect(block).toHaveTextContent('https://abcd.supabase.co')
    expect(block).toHaveTextContent('Supabase, in classes.dex')
    expect(block).toHaveTextContent('Firebase, in classes.dex')
    expect(within(block).queryByRole('button')).toBeNull()
  })
})
