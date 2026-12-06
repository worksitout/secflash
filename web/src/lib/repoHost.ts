// Where an app's repo lives (GitHub, GitLab or Bitbucket): the host's name for labels, the value a
// repo picker holds (a GitHub repo is plain "owner/name", as it always was; another host's repo
// carries its host, "gitlab:group/project"), and the link to one line of a file in each host's
// shape. The repo's own page comes from the API (app.repo_url), which knows a self-hosted address.
// Uses: nothing. Used by: api/hooks-repos, components (RepoLink, AddAppForm, UploadForm,
// report/flowFormat), pages/app (AppSettingsBlocks, CodeSection, GithubIssuesBlock,
// PullRequestReviewBlock), tests.

export type RepoHostKey = 'github' | 'gitlab' | 'bitbucket'

export const REPO_HOST_NAMES: Record<RepoHostKey, string> = {
  github: 'GitHub',
  gitlab: 'GitLab',
  bitbucket: 'Bitbucket',
}

/** An app's repo host; apps from before hosts existed are on GitHub. */
export function hostKey(app: { repo_host?: string | null }): RepoHostKey {
  return app.repo_host === 'gitlab' || app.repo_host === 'bitbucket' ? app.repo_host : 'github'
}

export function hostName(app: { repo_host?: string | null }): string {
  return REPO_HOST_NAMES[hostKey(app)]
}

/** The app's repo when it is on GitHub, else '': what the GitHub-only settings go by. */
export function githubRepo(app: { repo?: string | null; repo_host?: string | null }): string {
  return app.repo && hostKey(app) === 'github' ? app.repo : ''
}

/** What a repo picker holds for a repo on a host. */
export function repoValue(host: string | null | undefined, repo: string): string {
  return !repo || !host || host === 'github' ? repo : `${host}:${repo}`
}

/** The repo and host a picker value stands for, as the API takes them. */
export function splitRepo(value: string): { repo: string; repo_host: RepoHostKey } {
  const m = /^(gitlab|bitbucket):(.*)$/.exec(value.trim())
  if (m) return { repo: m[2], repo_host: m[1] as RepoHostKey }
  return { repo: value.trim(), repo_host: 'github' }
}

/** Whether a finding's link points at a file in a repo, on any of the hosts. */
export function isFileLink(link: string): boolean {
  return /^https:\/\/[^/]+\/.+\/(blob|src)\/[^/]+\/./.test(link)
}

/** A link to one line, from a link to the file on any host (Bitbucket marks lines its own way). */
export function lineLink(fileLink: string, line: number): string {
  const base = fileLink.replace(/#.*$/, '')
  return base.startsWith('https://bitbucket.org/') ? `${base}#lines-${line}` : `${base}#L${line}`
}
