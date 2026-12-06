// Tests for ApiDownBanner: hidden while the API answers, shown after two failures, and gone again
// (with every query refreshed) once /api/health answers.
// Uses: vitest, @testing-library/react, @tanstack/react-query, ApiDownBanner, lib/apiStatus.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { reportApiFailure, resetApiStatus } from '@/lib/apiStatus'
import { ApiDownBanner } from './ApiDownBanner'

const TEXT = /Can't reach the SecFlash server/

function setup() {
  const qc = new QueryClient()
  const invalidate = vi.spyOn(qc, 'invalidateQueries')
  render(
    <QueryClientProvider client={qc}>
      <ApiDownBanner />
    </QueryClientProvider>,
  )
  return { invalidate }
}

beforeEach(resetApiStatus)
afterEach(() => vi.unstubAllGlobals())

describe('ApiDownBanner', () => {
  it('shows after two failures and clears itself when the health check answers', async () => {
    const { invalidate } = setup()
    expect(screen.queryByText(TEXT)).toBeNull()
    act(() => {
      reportApiFailure()
      reportApiFailure()
    })
    expect(screen.getByText(TEXT)).toBeInTheDocument()

    const fetchMock = vi.fn().mockRejectedValueOnce(new TypeError('Failed to fetch'))
    fetchMock.mockResolvedValue(new Response('{"status":"ok"}', { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    await userEvent.click(screen.getByRole('button', { name: 'Try now' }))
    expect(screen.getByText(TEXT)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Try now' }))
    expect(screen.queryByText(TEXT)).toBeNull()
    expect(fetchMock).toHaveBeenCalledWith('/api/health', { credentials: 'same-origin' })
    expect(invalidate).toHaveBeenCalled()
  })
})
