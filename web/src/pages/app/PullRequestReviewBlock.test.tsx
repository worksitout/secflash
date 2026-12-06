// Tests for App settings → Pull request reviews: off by default, Save sends the switch and the
// floor together, a public repo can't turn it on, and the block says when the repo isn't linked,
// when reviews paused and when the token can't write to pull requests.
// Uses: vitest, @testing-library/react, PullRequestReviewBlock (hooks mocked). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { PullRequestReviewBlock } from './PullRequestReviewBlock'
import { pickOption } from '@/test/select'

const mutate = vi.fn()
let repos = [{ full_name: 'acme/shop', private: true }]
vi.mock('@/api/hooks', () => ({ useUpdateApp: () => ({ mutate, isPending: false }) }))
vi.mock('@/api/hooks-projects', () => ({ useGithubRepos: () => ({ data: repos }) }))

const app = (over: Partial<App> = {}) =>
  ({
    id: 5,
    repo: 'acme/shop',
    pr_review: false,
    pr_review_fail_on: 'critical',
    pr_review_paused: '',
    pr_review_last: null,
    ...over,
  }) as unknown as App

const show = (a: App) =>
  render(
    <MemoryRouter>
      <PullRequestReviewBlock app={a} />
    </MemoryRouter>,
  )

beforeEach(() => {
  mutate.mockReset()
  repos = [{ full_name: 'acme/shop', private: true }]
})

describe('PullRequestReviewBlock', () => {
  it('is off by default and saves the switch with the floor', async () => {
    show(app())
    const tick = screen.getByRole('checkbox', { name: 'Review pull requests' })
    expect(tick).not.toBeChecked()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await userEvent.click(tick)
    await pickOption(userEvent, screen.getByLabelText('Fail the check at'), 'medium')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mutate.mock.calls[0][0]).toEqual({ pr_review: true, pr_review_fail_on: 'medium' })
  })

  it('asks for a repo first', () => {
    show(app({ repo: null }))
    expect(
      screen.getByText('Link a private GitHub repo above to turn this on.'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('checkbox')).toBeNull()
  })

  it('stays off for a public repo', () => {
    repos = [{ full_name: 'acme/shop', private: false }]
    show(app())
    expect(screen.getByText(/acme\/shop is public/)).toBeInTheDocument()
    expect(screen.queryByRole('checkbox')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
  })

  it('says when the token can’t write to pull requests, and how the last review ended', () => {
    const error = 'The GitHub token can’t write to pull requests. It needs Commit statuses.'
    show(
      app({
        pr_review: true,
        pr_review_last: { at: '2026-11-10T09:00:00Z', number: 48, verdict: 'fail', error },
      }),
    )
    expect(screen.getByText(error)).toBeInTheDocument()
    expect(screen.getByText(/pull request #48: failed\./)).toBeInTheDocument()
  })

  it('says why reviews paused', () => {
    show(app({ pr_review: true, pr_review_paused: 'acme/shop is public.' }))
    expect(screen.getByText('Paused: acme/shop is public.')).toBeInTheDocument()
    expect(screen.getByText(/No review yet/)).toBeInTheDocument()
  })
})
