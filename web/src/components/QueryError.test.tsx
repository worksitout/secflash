// Tests for QueryError: nothing while a query is fine (or still has old data), the server's message
// or a "didn't answer" line when it failed, and Retry refetches.
// Uses: vitest, @testing-library/react, QueryError, api/client (ApiError). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ApiError } from '@/api/client'
import { QueryError } from './QueryError'

describe('QueryError', () => {
  it('renders nothing for a query that worked or still has data', () => {
    const { container } = render(
      <>
        <QueryError query={{ isError: false, data: undefined }} what="the issues" />
        <QueryError query={{ isError: true, data: [], error: new Error('x') }} what="the issues" />
      </>,
    )
    expect(container).toBeEmptyDOMElement()
  })

  it("shows the server's message and retries", async () => {
    const refetch = vi.fn()
    render(
      <QueryError
        query={{ isError: true, error: new ApiError(422, 'bad filter'), refetch }}
        what="the issues"
      />,
    )
    expect(screen.getByRole('heading', { name: 'Could not load the issues' })).toBeInTheDocument()
    expect(screen.getByText('bad filter')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(refetch).toHaveBeenCalledTimes(1)
  })

  it('says the server did not answer for a network error', () => {
    render(
      <QueryError
        query={[{ isError: false }, { isError: true, error: new TypeError('Failed to fetch') }]}
        what="the scans"
      />,
    )
    expect(screen.getByText(/server didn't answer/)).toBeInTheDocument()
  })
})
