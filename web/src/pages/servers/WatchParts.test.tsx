// Tests for what the updates and backup watch adds to the Server page's protection rows: the
// line under automatic patches, backups and Diun; nothing on other servers or on a box that never
// had a backup; and the dialogs with the backup alert hours, the restore test and newer images.
// Uses: vitest, @testing-library/react, ProtectionCards, test/select. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { RoleContext } from '@/components/AdminOnly'
import { pickOption } from '@/test/select'
import { ProtectionCards } from './ProtectionCards'

const item = (over: Record<string, unknown>) => ({
  kind: 'protection',
  what: '',
  ram: '',
  checks: 'inside',
  verifiable: true,
  steps: [],
  test_steps: [],
  docs: '/docs/server-protections',
  alternative_to: '',
  status: 'on',
  detail: '',
  evidence: {},
  verified_at: null,
  verifying: false,
  ...over,
})
const ITEMS = [
  item({
    id: 'backups',
    name: 'Nightly encrypted backups (restic)',
    test_steps: [
      { label: 'Restore the latest backup into a scratch folder', cmd: 'restic restore latest' },
      { label: 'Check the database dump is readable', cmd: 'pg_restore --list' },
    ],
  }),
  item({ id: 'diun', name: 'Image-update alerts (Diun)' }),
  item({ id: 'crowdsec', name: 'Ban IPs that hammer SSH (CrowdSec)' }),
  item({ id: 'auto_patches', kind: 'harden', name: 'Turn on automatic security patches' }),
]
const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
const CHOICES = [
  { hours: 24, label: '24 hours' },
  { hours: 36, label: '36 hours' },
  { hours: 48, label: '2 days' },
  { hours: 72, label: '3 days' },
  { hours: 168, label: '7 days' },
  { hours: 0, label: 'Off' },
]
const updates = (over: Record<string, unknown> = {}) => ({
  auto: 'on',
  last_run_at: hoursAgo(7),
  last_run_stale: false,
  pending_readable: true,
  pending_note: '',
  waiting: 0,
  packages: [],
  oldest_since: null,
  waiting_too_long: false,
  reboot_needed: false,
  reboot_since: null,
  reboot_too_long: false,
  ...over,
})
const backup = (over: Record<string, unknown> = {}) => ({
  last_ok: hoursAgo(9),
  known: true,
  old: false,
  missing: false,
  alert_hours: 36,
  choices: CHOICES,
  ...over,
})
const watchOf = (over: Record<string, unknown> = {}) => ({
  checked_at: hoursAgo(2),
  error: '',
  timer_off: false,
  updates: updates(),
  backup: backup(),
  restore_test: null,
  images: [],
  ...over,
})

let watch: unknown
let asked: [number, boolean][] = []
const setAlert = vi.fn()
const record = vi.fn()

vi.mock('@/api/hooks-servers', () => ({
  useProtections: () => ({ data: ITEMS }),
  useVerifyProtections: () => ({ mutate: vi.fn(), isPending: false }),
  useServerWatch: (id: number, enabled: boolean) => {
    asked.push([id, enabled])
    return { data: enabled ? watch : undefined }
  },
  useSetBackupAlert: () => ({ mutate: setAlert, isPending: false }),
  useRecordRestoreTest: () => ({ mutate: record, isPending: false }),
}))

beforeEach(() => {
  watch = watchOf()
  asked = []
  setAlert.mockClear()
  record.mockClear()
})

function show(isLocal = true, admin = true) {
  return render(
    <MemoryRouter>
      <RoleContext.Provider value={admin}>
        <ProtectionCards serverId={1} isLocal={isLocal} />
      </RoleContext.Provider>
    </MemoryRouter>,
  )
}

/** The row of one protection: its name, status, Verify and the watch's line. */
const row = (name: RegExp) =>
  screen.getByRole('button', { name }).parentElement!.parentElement as HTMLElement

describe('The updates and backup watch on the Server page', () => {
  it('a healthy box says so in one line under each watched row', () => {
    show()
    const patches = row(/Open Turn on automatic security patches/)
    expect(patches).toHaveTextContent('No security updates waiting')
    expect(patches).toHaveTextContent('Last ran 7 hours ago')
    expect(patches).not.toHaveTextContent('Reboot')
    const backups = row(/Open Nightly encrypted backups/)
    expect(backups).toHaveTextContent('Last good backup: 9 hours ago')
    expect(backups).toHaveTextContent('No restore test yet')
    // Nothing newer was reported, and CrowdSec isn't watched: no line at all.
    expect(row(/Open Image-update alerts/).querySelector('p')).toBeNull()
    expect(row(/Open Ban IPs/).querySelector('p')).toBeNull()
  })

  it('names what waits, and marks what has waited too long', () => {
    watch = watchOf({
      updates: updates({
        waiting: 3,
        packages: ['openssl', 'libssl3t64', 'curl'],
        oldest_since: hoursAgo(9 * 24),
        waiting_too_long: true,
        last_run_at: hoursAgo(5 * 24),
        last_run_stale: true,
        reboot_needed: true,
        reboot_since: hoursAgo(2 * 24),
      }),
    })
    show()
    const patches = row(/Open Turn on automatic security patches/)
    const waiting = within(patches).getByText(/3 security updates waiting/)
    expect(waiting).toHaveTextContent('3 security updates waiting, first seen 9 days ago')
    expect(waiting).toHaveClass('text-medium')
    expect(within(patches).getByText(/Last ran 5 days ago/).parentElement).toHaveClass(
      'text-medium',
    )
    // The reboot has only waited two days: shown, not marked.
    const reboot = within(patches).getByText(/Reboot waiting since 2 days ago/)
    expect(reboot.parentElement).not.toHaveClass('text-medium')
  })

  it('says plainly when waiting updates cannot be read, and when no run is recorded', async () => {
    const note = 'Can’t read on this system: SecFlash reads waiting updates on Debian and Ubuntu only.'
    watch = watchOf({
      updates: updates({ pending_readable: false, pending_note: note, last_run_at: null }),
    })
    show()
    const patches = row(/Open Turn on automatic security patches/)
    expect(patches).toHaveTextContent('Waiting updates can’t be read here')
    expect(patches).toHaveTextContent('No run recorded yet')
    await userEvent.click(screen.getByRole('button', { name: /Open Turn on automatic/ }))
    expect(within(screen.getByRole('dialog')).getByText(note)).toBeInTheDocument()
  })

  it('a box that never had a backup shows nothing about backups', async () => {
    watch = watchOf({ backup: backup({ known: false, last_ok: null }) })
    show()
    expect(row(/Open Nightly encrypted backups/).querySelector('p')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Open Nightly encrypted backups/ }))
    const dialog = within(screen.getByRole('dialog'))
    expect(dialog.queryByText('Restore test')).toBeNull()
    expect(dialog.queryByText('Last good backup')).toBeNull()
    expect(dialog.queryByRole('button', { name: 'I ran a restore test' })).toBeNull()
  })

  it('an old backup and one whose record is gone are marked', () => {
    watch = watchOf({ backup: backup({ last_ok: hoursAgo(50), old: true }) })
    const first = show()
    const old = within(row(/Open Nightly encrypted backups/)).getByText(/Last good backup/)
    expect(old).toHaveTextContent('Last good backup: 2 days ago')
    expect(old.parentElement).toHaveClass('text-medium')
    first.unmount()
    watch = watchOf({ backup: backup({ last_ok: null, missing: true }) })
    show()
    const gone = within(row(/Open Nightly encrypted backups/)).getByText(/Last good backup/)
    expect(gone).toHaveTextContent('Last good backup: its record is gone')
    expect(gone).toHaveClass('text-medium')
  })

  it('the backup dialog has the restore test, its button and the alert hours', async () => {
    const user = userEvent.setup()
    watch = watchOf({ restore_test: { at: '2026-11-12T10:00:00Z', user_id: 4 } })
    show()
    expect(row(/Open Nightly encrypted backups/)).toHaveTextContent(/Last restore test: .*2026/)
    await user.click(screen.getByRole('button', { name: /Open Nightly encrypted backups/ }))
    const dialog = within(screen.getByRole('dialog'))
    expect(dialog.getByText('Restore test')).toBeInTheDocument()
    expect(dialog.getByText('restic restore latest')).toBeInTheDocument()
    expect(dialog.getByText('pg_restore --list')).toBeInTheDocument()
    expect(dialog.getByText(/Last restore test: .*2026/)).toBeInTheDocument()
    await user.click(dialog.getByRole('button', { name: 'I ran a restore test' }))
    expect(record).toHaveBeenCalledWith(1, expect.anything())
    await pickOption(user, dialog.getByLabelText(/Alert when the last good backup is older/), '48')
    expect(setAlert).toHaveBeenCalledWith({ id: 1, hours: 48 }, expect.anything())
  })

  it('a member sees the alert hours locked', async () => {
    show(true, false)
    await userEvent.click(screen.getByRole('button', { name: /Open Nightly encrypted backups/ }))
    const dialog = within(screen.getByRole('dialog'))
    expect(dialog.getByLabelText(/Alert when the last good backup is older/)).toBeDisabled()
    expect(dialog.getByText('Admins only')).toBeInTheDocument()
  })

  it('lists newer images in the Diun dialog', async () => {
    watch = watchOf({
      images: [
        {
          image: 'postgres',
          running: '16.15-alpine',
          newer: '16.17-alpine',
          new_build: false,
          first_seen: '2026-11-15T06:00:00Z',
        },
        {
          image: 'debian',
          running: 'bookworm-slim',
          newer: 'bookworm-slim',
          new_build: true,
          first_seen: '2026-11-16T06:00:00Z',
        },
      ],
    })
    show()
    expect(row(/Open Image-update alerts/)).toHaveTextContent('2 newer images')
    await userEvent.click(screen.getByRole('button', { name: /Open Image-update alerts/ }))
    const dialog = within(screen.getByRole('dialog'))
    expect(dialog.getByText('Newer images')).toBeInTheDocument()
    const rows = dialog.getAllByRole('row')
    expect(rows[0]).toHaveTextContent('ImageRunningNewerFirst seen')
    expect(rows[1]).toHaveTextContent(/postgres16\.15-alpine16\.17-alpine.*2026/)
    expect(rows[2]).toHaveTextContent('bookworm-slim, new build')
  })

  it('says when the watch is off or its last look failed', async () => {
    watch = watchOf({ timer_off: true })
    const first = show()
    await userEvent.click(screen.getByRole('button', { name: /Open Turn on automatic/ }))
    const off = within(screen.getByRole('dialog'))
    expect(off.getByText(/The watch is off/)).toBeInTheDocument()
    expect(off.getByRole('link', { name: 'Schedules' })).toHaveAttribute('href', '/schedules')
    first.unmount()
    watch = watchOf({ error: 'could not reach host-audit: ConnectError' })
    show()
    await userEvent.click(screen.getByRole('button', { name: /Open Turn on automatic/ }))
    expect(
      within(screen.getByRole('dialog')).getByText(/The last look failed: could not reach/),
    ).toBeInTheDocument()
  })

  it('another server asks for no watch and shows none', () => {
    show(false)
    expect(asked.every(([, enabled]) => enabled === false)).toBe(true)
    expect(screen.queryByText(/security updates? waiting/)).toBeNull()
    expect(screen.queryByText(/Last good backup/)).toBeNull()
  })

  it('shows nothing before the first look', () => {
    watch = watchOf({ checked_at: null, updates: null, backup: backup({ known: false, last_ok: null }) })
    show()
    expect(row(/Open Turn on automatic security patches/).querySelector('p')).toBeNull()
    expect(row(/Open Nightly encrypted backups/).querySelector('p')).toBeNull()
  })
})
