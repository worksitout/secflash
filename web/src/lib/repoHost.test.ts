// Tests for the repo host helpers and the picker list: what a picker holds for a repo on each
// host, the line link per host, which links count as file links, the list flattened from
// GET /api/repos (a failed host next to a working one, none connected), and that the GitLab card
// names the two read-only scopes.
// Uses: lib/repoHost, api/hooks-repos (flattenRepos), lib/integrations, report/flowFormat.
import { describe, expect, it } from 'vitest'
import { flattenRepos, type HostRepos, NO_HOST } from '@/api/hooks-repos'
import { placeFlows } from '@/components/report/flowFormat'
import { INTEGRATIONS } from './integrations'
import {
  githubRepo,
  hostKey,
  hostName,
  isFileLink,
  lineLink,
  repoValue,
  splitRepo,
} from './repoHost'

const SHA = '8b8786b6641b258f5f8770d5d0d3c5f35a5f4598'
const repo = (full_name: string, host: string) => ({
  host,
  full_name,
  default_branch: 'main',
  private: true,
})

describe('repo hosts', () => {
  it('keeps a GitHub repo plain and marks another host in the picker value', () => {
    expect(repoValue('github', 'me/shop')).toBe('me/shop')
    expect(repoValue(undefined, 'me/shop')).toBe('me/shop')
    expect(repoValue('gitlab', 'acme/web/shop')).toBe('gitlab:acme/web/shop')
    expect(splitRepo('me/shop')).toEqual({ repo: 'me/shop', repo_host: 'github' })
    expect(splitRepo('gitlab:acme/web/shop')).toEqual({
      repo: 'acme/web/shop',
      repo_host: 'gitlab',
    })
    expect(splitRepo('bitbucket:ws/shop')).toEqual({ repo: 'ws/shop', repo_host: 'bitbucket' })
    expect(splitRepo('')).toEqual({ repo: '', repo_host: 'github' })
  })

  it('names an app’s host, GitHub for apps from before hosts existed', () => {
    expect(hostKey({})).toBe('github')
    expect(hostName({ repo_host: 'gitlab' })).toBe('GitLab')
    expect(hostName({ repo_host: 'bitbucket' })).toBe('Bitbucket')
    expect(githubRepo({ repo: 'me/shop', repo_host: 'github' })).toBe('me/shop')
    expect(githubRepo({ repo: 'acme/shop', repo_host: 'gitlab' })).toBe('')
  })

  it('links a line in each host’s shape', () => {
    const gh = `https://github.com/me/shop/blob/${SHA}/src/app.py#L3`
    const gl = `https://gitlab.com/acme/web/shop/-/blob/${SHA}/src/app.py#L3`
    const bb = `https://bitbucket.org/ws/shop/src/${SHA}/src/app.py#lines-3`
    expect(lineLink(gh, 9)).toBe(`https://github.com/me/shop/blob/${SHA}/src/app.py#L9`)
    expect(lineLink(gl, 9)).toBe(`https://gitlab.com/acme/web/shop/-/blob/${SHA}/src/app.py#L9`)
    expect(lineLink(bb, 9)).toBe(`https://bitbucket.org/ws/shop/src/${SHA}/src/app.py#lines-9`)
    expect([gh, gl, bb].every(isFileLink)).toBe(true)
    expect(isFileLink('https://docs.example.com/guide')).toBe(false)
    expect(isFileLink('')).toBe(false)
  })

  it('gives a flow step on GitLab or Bitbucket its own line link', () => {
    const flows = [{ steps: [{ kind: 'source', file: 'src/app.py', line: 7 }] }]
    const at = (link: string) => placeFlows({ file: 'src/app.py', link, flows })[0]?.steps[0]?.href
    expect(at(`https://gitlab.com/acme/shop/-/blob/${SHA}/src/app.py#L3`)).toBe(
      `https://gitlab.com/acme/shop/-/blob/${SHA}/src/app.py#L7`,
    )
    expect(at(`https://bitbucket.org/ws/shop/src/${SHA}/src/app.py#lines-3`)).toBe(
      `https://bitbucket.org/ws/shop/src/${SHA}/src/app.py#lines-7`,
    )
    expect(at('')).toBeUndefined()
  })
})

describe('the picker list', () => {
  const github: HostRepos = {
    host: 'github',
    name: 'GitHub',
    connected: true,
    repos: [repo('me/shop', 'github')],
  }
  const gitlab: HostRepos = {
    host: 'gitlab',
    name: 'GitLab',
    connected: true,
    repos: [repo('acme/web/shop', 'gitlab')],
  }
  const off = (h: HostRepos): HostRepos => ({ ...h, connected: false, repos: [] })

  it('lists GitHub alone exactly as before', () => {
    const { repos, failed } = flattenRepos([github, off(gitlab)])
    expect(repos.map((r) => [r.full_name, r.label])).toEqual([['me/shop', 'me/shop']])
    expect(failed).toEqual([])
  })

  it('marks each repo with its host once two are connected', () => {
    const { repos } = flattenRepos([github, gitlab])
    expect(repos.map((r) => [r.full_name, r.label, r.host])).toEqual([
      ['me/shop', 'me/shop · GitHub', 'github'],
      ['gitlab:acme/web/shop', 'acme/web/shop · GitLab', 'gitlab'],
    ])
  })

  it('keeps the working host when another fails, and fails when none works', () => {
    const broken = { ...gitlab, repos: [], error: 'GitLab says the token isn’t valid.' }
    expect(flattenRepos([github, broken]).failed).toEqual([
      'GitLab: GitLab says the token isn’t valid.',
    ])
    expect(() => flattenRepos([off(github), broken])).toThrow('GitLab says the token')
    expect(() => flattenRepos([off(github), off(gitlab)])).toThrow(NO_HOST)
  })
})

describe('the repo host cards', () => {
  it('names Bitbucket’s read-only scopes and asks for the email and workspace', () => {
    const card = INTEGRATIONS.find((i) => i.id === 'bitbucket')
    expect(card?.group).toBe('code')
    expect(card?.logo).not.toBeNull()
    expect(
      card?.steps.some((s) => s.code === 'read:repository:bitbucket, read:workspace:bitbucket'),
    ).toBe(true)
    expect(card?.fields?.map((f) => f.key)).toEqual(['bitbucket_email', 'bitbucket_workspace'])
    expect(card?.keyLink?.href).toBe('https://id.atlassian.com/manage-profile/security/api-tokens')
  })

  it('names GitLab’s two read-only scopes and where the token is made', () => {
    const card = INTEGRATIONS.find((i) => i.id === 'gitlab')
    expect(card?.group).toBe('code')
    expect(card?.logo).not.toBeNull()
    expect(card?.steps.some((s) => s.code === 'read_api, read_repository')).toBe(true)
    expect(card?.keyLink?.href).toContain('/-/user_settings/personal_access_tokens')
    expect(card?.fields?.[0]).toMatchObject({ key: 'gitlab_url', optional: true })
  })

  it('has a GitHub Issues card that uses GitHub’s token and names the permission', () => {
    const card = INTEGRATIONS.find((i) => i.id === 'github-issues')
    expect(card?.group).toBe('tracking')
    expect(card?.secretKey).toBe('github_token')
    expect(card?.steps.some((s) => s.code === 'Issues: Read and write')).toBe(true)
  })
})
