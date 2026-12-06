// Tests for a report's actions: which of Cancel, Retry and Delete each status offers, a retry of a
// report with attack-style checks warns first, and Delete asks before it deletes.
// Uses: vitest, @testing-library/react, ScanActions, lib/scanStatus. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Scan } from '@/api/types'
import { attackChecks, canRetry } from '@/lib/scanStatus'
import { ScanActions } from './ScanActions'

const retry = vi.fn()
const del = vi.fn()
vi.mock('@/api/hooks-scans', () => ({
  useCancelScan: () => ({ mutate: vi.fn(), isPending: false }),
  useRetryScan: () => ({ mutate: retry, isPending: false }),
  useDeleteScan: () => ({ mutate: del, isPending: false }),
}))

const scan = (status: string, summary: Record<string, unknown> = {}): Scan => ({
  id: 5,
  app_id: 1,
  app_name: 'Shop',
  kind: 'custom',
  trigger: 'manual',
  commit_code_scan: false,
  status,
  progress: '',
  error: '',
  summary,
  created_at: '2026-10-01T00:00:00Z',
  started_at: '2026-10-01T00:00:00Z',
  finished_at: '2026-10-01T00:01:00Z',
})

function show(s: Scan) {
  return render(
    <MemoryRouter>
      <ScanActions scan={s} afterDelete="/reports" />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  retry.mockReset()
  del.mockReset()
})

describe('scan actions', () => {
  it('offers what each status allows', () => {
    expect(canRetry(scan('done', { failed_checks: ['speed'] }))).toBe(true) // partial
    expect(canRetry(scan('done'))).toBe(false)
    const { unmount } = show(scan('running'))
    expect(screen.getByRole('button', { name: /Cancel/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Retry|Delete/ })).toBeNull()
    unmount()
    show(scan('failed'))
    expect(screen.queryByRole('button', { name: /Cancel/ })).toBeNull()
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Delete/ })).toBeInTheDocument()
  })

  it('retries a look-only scan at once', async () => {
    const user = userEvent.setup()
    show(scan('cancelled', { kinds: ['headers', 'tls'] }))
    await user.click(screen.getByRole('button', { name: /Retry/ }))
    expect(retry).toHaveBeenCalledWith(5, expect.anything())
  })

  it('warns before retrying attack-style checks', async () => {
    const user = userEvent.setup()
    const s = scan('failed', { kinds: ['headers', 'zap_full', 'load_test'] })
    expect(attackChecks(s)).toHaveLength(2)
    show(s)
    await user.click(screen.getByRole('button', { name: /Retry/ }))
    expect(retry).not.toHaveBeenCalled()
    expect(await screen.findByText(/authorized to test/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Retry with attacks/ }))
    expect(retry).toHaveBeenCalledWith(5, expect.anything())
  })

  it('asks before deleting', async () => {
    const user = userEvent.setup()
    show(scan('done'))
    await user.click(screen.getByRole('button', { name: /^Delete$/ }))
    expect(del).not.toHaveBeenCalled()
    expect(await screen.findByText(/issues it found, and their history, stay/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Delete report/ }))
    expect(del).toHaveBeenCalledWith(5, expect.anything())
  })
})
