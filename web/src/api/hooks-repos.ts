// The repos every connected host's token can read (GET /api/repos), flattened for the repo
// pickers. A GitHub repo keeps its plain name as the picker's value; another host's repo carries
// its host ("gitlab:group/project", lib/repoHost) and says so in its label. It fails, with a plain
// sentence, only when no host is connected or none of the connected ones could be listed.
// Uses: api/client, hooks-projects (the repo's type), lib/repoHost.
// Used by: components (RepoLink, AddAppForm), pages/app/AppSettingsBlocks.
import { useQuery } from '@tanstack/react-query'
import { REPO_HOST_NAMES, type RepoHostKey, repoValue } from '@/lib/repoHost'
import { api, call } from './client'
import type { GithubRepo } from './hooks-projects'

/** A repo in a picker: `full_name` is the picker's value, `label` what it shows. */
export type PickRepo = GithubRepo & { host: RepoHostKey; label: string }

export interface HostRepos {
  host: string
  name: string
  connected: boolean
  error?: string | null
  repos: (GithubRepo & { host: string })[]
}

export const NO_HOST = 'Connect GitHub first: Integrations → GitHub.'

/** One list for the pickers, or why there is none. Hosts that failed while another worked are
 * in `failed`, so a picker can say which one is missing. */
export function flattenRepos(hosts: HostRepos[]): { repos: PickRepo[]; failed: string[] } {
  const on = hosts.filter((h) => h.connected)
  const failed = on.filter((h) => h.error)
  if (on.length === 0) throw new Error(NO_HOST)
  if (failed.length === on.length) throw new Error(failed[0].error ?? NO_HOST)
  const several = on.length > 1
  const repos = on.flatMap((h) =>
    h.repos.map((r) => ({
      ...r,
      host: h.host as RepoHostKey,
      full_name: repoValue(h.host, r.full_name),
      label: several || h.host !== 'github' ? `${r.full_name} · ${h.name}` : r.full_name,
    })),
  )
  return { repos, failed: failed.map((h) => `${h.name}: ${h.error}`) }
}

export function useRepos(enabled = true) {
  const q = useQuery({
    enabled,
    queryKey: ['repos'],
    queryFn: async () => flattenRepos((await call(api.GET('/api/repos'))) as HostRepos[]),
    staleTime: 60_000,
    retry: false,
  })
  return {
    data: q.data?.repos,
    failed: q.data?.failed ?? [],
    isLoading: q.isLoading,
    isError: q.isError,
    error: q.error,
  }
}

export { REPO_HOST_NAMES }
