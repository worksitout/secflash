// Tests for the "scan finished" toasts: one per scan that finishes while the page is open, none
// for scans already finished at load or for re-checks, a failed scan says so.
// Uses: vitest, @testing-library/react, ScanFinishedToasts. Used by: `pnpm test`.
import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { Scan } from '@/api/types'
import { newlyFinished, newWatchState, ScanFinishedToasts } from './ScanFinishedToasts'

const scan = (id: number, status: string, kind = 'custom'): Scan => ({
  id,
  app_id: 1,
  app_name: 'Shop',
  kind,
  trigger: 'manual',
  commit_code_scan: false,
  status,
  progress: '',
  error: '',
  summary: {},
  created_at: '2026-10-01T00:00:00Z',
  started_at: null,
  finished_at: null,
})

let data: Scan[] = []
vi.mock('@/api/hooks', () => ({ useScans: () => ({ data }) }))
const success = vi.fn()
const error = vi.fn()
vi.mock('sonner', () => ({
  toast: { success: (...a: unknown[]) => success(...a), error: (...a: unknown[]) => error(...a) },
}))

describe('newlyFinished', () => {
  it('reports each scan once, only when it finished after the first list', () => {
    const st = newWatchState()
    expect(newlyFinished(st, [scan(3, 'running'), scan(2, 'done'), scan(1, 'failed')])).toEqual([])
    expect(newlyFinished(st, [scan(3, 'running'), scan(2, 'done')])).toEqual([])
    const ids = (l: Scan[]) => l.map((s) => s.id)
    // 3 finished; 4 started and finished between two polls; 5 is a re-check.
    expect(
      ids(newlyFinished(st, [scan(5, 'done', 'recheck'), scan(4, 'done'), scan(3, 'done')])),
    ).toEqual([4, 3])
    expect(ids(newlyFinished(st, [scan(4, 'done'), scan(3, 'done')]))).toEqual([])
  })
})

describe('ScanFinishedToasts', () => {
  it('toasts with a link to the report, and says when a scan failed', () => {
    data = [scan(1, 'running'), scan(2, 'running')]
    const ui = (
      <MemoryRouter>
        <ScanFinishedToasts />
      </MemoryRouter>
    )
    const { rerender } = render(ui)
    expect(success).not.toHaveBeenCalled()
    data = [scan(1, 'done'), scan(2, 'failed')]
    rerender(
      <MemoryRouter>
        <ScanFinishedToasts />
      </MemoryRouter>,
    )
    expect(success).toHaveBeenCalledTimes(1)
    expect(success.mock.calls[0][0]).toBe('Report of Shop finished')
    expect(success.mock.calls[0][1].action.label).toBe('View report')
    expect(error).toHaveBeenCalledWith('Report of Shop failed', expect.anything())
  })
})
