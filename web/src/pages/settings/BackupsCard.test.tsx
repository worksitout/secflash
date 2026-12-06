// Tests for the backups card: the password field and no Back up now until a password is saved,
// Save only from 8 characters, Back up now once it is, the files with date and size and their
// download link, Delete only after a confirm, and the status of the last run.
// Uses: vitest, @testing-library/react, BackupsCard. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Backups } from '@/api/hooks-backups'
import { BackupsCard, sizeText } from './BackupsCard'

const FILE = {
  kind: 'manual' as const,
  name: 'secflash-backup-2026-11-17-1430.sfbk',
  size: 14_890_000,
  created_at: '2026-11-17T14:30:20Z',
  file: '/api/settings/backups/manual/secflash-backup-2026-11-17-1430.sfbk/file',
}
const NIGHTLY = {
  kind: 'nightly' as const,
  name: 'secflash-backup-2026-11-17-0200.sfbk',
  size: 14_100_000,
  created_at: '2026-11-17T02:00:09Z',
  file: '/api/settings/backups/nightly/secflash-backup-2026-11-17-0200.sfbk/file',
}
const EMPTY: Backups = { password_set: false, running: false, last_run: null, files: [] }
const READY: Backups = {
  password_set: true,
  running: false,
  last_run: { at: '2026-11-17T14:30:20Z', kind: 'manual', ok: true, error: '' },
  files: [FILE, NIGHTLY],
}

let data = EMPTY
const save = vi.fn()
const start = vi.fn()
const remove = vi.fn()

vi.mock('@/api/hooks-backups', () => ({
  useBackups: () => ({ data, isLoading: false }),
  useSaveBackupPassword: () => ({ mutate: save, isPending: false }),
  useBackUpNow: () => ({ mutate: start, isPending: false }),
  useDeleteBackup: () => ({ mutate: remove, isPending: false }),
}))

beforeEach(() => {
  data = EMPTY
  save.mockReset()
  start.mockReset()
  remove.mockReset()
})

describe('BackupsCard', () => {
  it('shows the password field and no Back up now until a password is saved', async () => {
    const user = userEvent.setup()
    render(<BackupsCard />)
    expect(screen.queryByRole('button', { name: 'Back up now' })).toBeNull()
    const field = screen.getByLabelText(/Backup password/)
    expect(field).toHaveAttribute('type', 'password')
    expect(screen.getByText(/cannot be opened without this password/)).toBeInTheDocument()
    await user.type(field, 'sevench')
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.type(field, '!')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0]).toBe('sevench!')
  })

  it('starts a backup once a password is set', async () => {
    const user = userEvent.setup()
    data = READY
    render(<BackupsCard />)
    expect(screen.queryByLabelText(/Backup password/)).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Back up now' }))
    expect(start).toHaveBeenCalledTimes(1)
  })

  it('lists the files with their kind and size and a download link', () => {
    data = READY
    render(<BackupsCard />)
    expect(screen.getByText(FILE.name)).toBeInTheDocument()
    expect(screen.getByText(/Manual · .* · 14\.2 MB/)).toBeInTheDocument()
    expect(screen.getByText(/Nightly · .* · 13\.4 MB/)).toBeInTheDocument()
    const link = screen.getByRole('link', { name: `Download ${FILE.name}` })
    expect(link).toHaveAttribute('href', FILE.file)
    expect(link).toHaveAttribute('download', FILE.name)
  })

  it('deletes only after a confirm', async () => {
    const user = userEvent.setup()
    data = READY
    render(<BackupsCard />)
    await user.click(screen.getByRole('button', { name: `Delete ${NIGHTLY.name}` }))
    expect(remove).not.toHaveBeenCalled()
    const dialog = within(screen.getByRole('dialog'))
    await user.click(dialog.getByRole('button', { name: 'Delete' }))
    expect(remove.mock.calls[0][0]).toEqual(NIGHTLY)
  })

  it('says a backup is being made and holds the button', () => {
    data = { ...READY, running: true }
    render(<BackupsCard />)
    expect(screen.getByText('Making a backup')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Back up now' })).toBeDisabled()
  })

  it('says why the last backup failed', () => {
    data = {
      ...READY,
      last_run: { at: '2026-11-17T14:30:20Z', kind: 'manual', ok: false, error: 'pg_dump: no' },
    }
    render(<BackupsCard />)
    expect(screen.getByText(/^Backup failed/)).toBeInTheDocument()
    expect(screen.getByText('pg_dump: no')).toBeInTheDocument()
  })

  it('lets the password be changed', async () => {
    const user = userEvent.setup()
    data = READY
    render(<BackupsCard />)
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    expect(screen.getByLabelText(/Backup password/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.getByRole('button', { name: 'Back up now' })).toBeInTheDocument()
  })

  it('writes sizes in the nearest unit', () => {
    expect(sizeText(300)).toBe('1 KB')
    expect(sizeText(830_000)).toBe('811 KB')
    expect(sizeText(14_890_000)).toBe('14.2 MB')
    expect(sizeText(1_400_000_000)).toBe('1.3 GB')
  })
})
