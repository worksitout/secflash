// GithubRepos: inside the GitHub card (and its pop-up) on the Cloud page, each linked repo with
// the state of its six settings as the newest check read them: On, Off, Not available on this repo
// (a private repo whose GitHub plan doesn't include it) or Needs more permission. What is Off is a
// finding below. Only GitHub's check sends a repo list, so the other cards show nothing here.
// Uses: hooks-cloud (types), lib/utils. Used by: ProviderDetail.
import type { GithubRepo, RepoPartState } from '@/api/hooks-cloud'
import { cn } from '@/lib/utils'

const PARTS: [keyof GithubRepo['parts'], string][] = [
  ['branch_protection', 'Branch protection'],
  ['dependabot_alerts', 'Dependabot alerts'],
  ['dependabot_updates', 'Dependabot security updates'],
  ['secret_scanning', 'Secret scanning'],
  ['push_protection', 'Push protection'],
  ['code_scanning', 'Code scanning'],
]

const WORDS: Record<RepoPartState, string> = {
  on: 'On',
  off: 'Off',
  unavailable: 'Not available on this repo',
  needs_permission: 'Needs more permission',
}

function Repo({ repo }: { repo: GithubRepo }) {
  return (
    <div role="group" aria-label={repo.repo}>
      <h3 className="mb-1 flex items-baseline gap-3 text-xs text-muted">
        <span className="font-mono text-fg">{repo.repo}</span>
        {repo.private ? 'Private' : 'Public'}
      </h3>
      <dl className="grid grid-cols-2 gap-x-8">
        {PARTS.map(([key, label]) => {
          const state = repo.parts[key]
          return (
            <div
              key={key}
              className="flex min-h-9 items-center justify-between gap-4 border-t border-line py-1.5 text-sm"
            >
              <dt>{label}</dt>
              <dd className={cn('text-right', state === 'on' ? 'text-ok' : 'text-muted')}>
                {WORDS[state]}
              </dd>
            </div>
          )
        })}
      </dl>
    </div>
  )
}

export function GithubRepos({ repos }: { repos?: GithubRepo[] }) {
  if (!repos) return null
  if (repos.length === 0) return <p className="text-sm text-muted">No app has a repo linked yet.</p>
  return (
    <div className="flex flex-col gap-5">
      {repos.map((repo) => (
        <Repo key={repo.repo} repo={repo} />
      ))}
    </div>
  )
}
