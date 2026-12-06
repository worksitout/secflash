// Tests for the repo settings in the GitHub card: each part's state in plain words, a private
// repo's paid parts as "Not available on this repo", nothing for a card without a repo list, and a
// line when no app has a repo.
// Uses: vitest, @testing-library/react, GithubRepos. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import type { GithubRepo } from '@/api/hooks-cloud'
import { GithubRepos } from './GithubRepos'

const REPO: GithubRepo = {
  repo: 'me/shop',
  private: true,
  branch: 'main',
  parts: {
    branch_protection: 'unavailable',
    dependabot_alerts: 'on',
    dependabot_updates: 'off',
    secret_scanning: 'unavailable',
    push_protection: 'unavailable',
    code_scanning: 'needs_permission',
  },
}

const state = (group: HTMLElement, label: string) =>
  within(group).getByText(label).nextElementSibling?.textContent

describe('GithubRepos', () => {
  it('says each part in plain words, per repo', () => {
    render(<GithubRepos repos={[REPO, { ...REPO, repo: 'me/site', private: false }]} />)
    const shop = screen.getByRole('group', { name: 'me/shop' })
    expect(shop).toHaveTextContent('Private')
    expect(state(shop, 'Branch protection')).toBe('Not available on this repo')
    expect(state(shop, 'Dependabot alerts')).toBe('On')
    expect(state(shop, 'Dependabot security updates')).toBe('Off')
    expect(state(shop, 'Secret scanning')).toBe('Not available on this repo')
    expect(state(shop, 'Code scanning')).toBe('Needs more permission')
    expect(screen.getByRole('group', { name: 'me/site' })).toHaveTextContent('Public')
  })

  it('shows nothing for a card that has no repo list', () => {
    const { container } = render(<GithubRepos />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says when no app has a repo linked', () => {
    render(<GithubRepos repos={[]} />)
    expect(screen.getByText('No app has a repo linked yet.')).toBeInTheDocument()
  })
})
