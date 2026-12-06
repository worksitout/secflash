// The GitHub pop-up's second step: which apps have a repo linked and which don't. Once the token
// is saved, an app without a repo gets "Looks like this one" (lib/repoMatch) with a one-click Link,
// or a link to its App settings to pick one; before that, the list only shows where each app
// stands. Linking saves the repo the way App settings does (PATCH /api/apps/:id). When an app has
// no likely repo and the token sees only a few, it says how to add the right one to the token.
// Uses: hooks (useApps, useUpdateApp), hooks-projects (useGithubRepos), RepoLink (repoSettings,
// LOOKS_LIKE, MissingRepoHint), lib/repoMatch, ui/button. Used by: IntegrationDetail (the GitHub card).
import { CircleCheck, GitBranch, Link2 } from 'lucide-react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useApps, useUpdateApp } from '@/api/hooks'
import { type GithubRepo, useGithubRepos } from '@/api/hooks-projects'
import type { App } from '@/api/types'
import { LOOKS_LIKE, MissingRepoHint, repoSettings } from '@/components/RepoLink'
import { Button } from '@/components/ui/button'
import { suggestRepo } from '@/lib/repoMatch'
import { errorText } from '@/lib/utils'

export function GithubAppRepos({ connected }: { connected: boolean }) {
  const apps = useApps()
  const repos = useGithubRepos(connected)
  const all = apps.data ?? []
  if (apps.isLoading || all.length === 0) return null
  const missing = all.filter((a) => !a.repo)
  return (
    <section
      aria-labelledby="github-apps"
      className="mt-6 rounded-lg border border-line bg-card p-4"
    >
      <h3 id="github-apps" className="text-sm font-semibold">
        {connected && missing.length > 0 ? 'Next: link a repo to each app' : 'Your apps'}
      </h3>
      <p className="mt-1 text-xs text-muted">
        {connected
          ? missing.length > 0
            ? `${missing.length} of ${all.length} apps have no repo yet. Link one here, in App settings → GitHub repo, or in the New report pop-up.`
            : 'Every app has a repo linked.'
          : 'Save the token first; then each app gets its own repo here or in App settings.'}
      </p>
      <ul className="mt-3 divide-y divide-line text-sm">
        {all.map((a) => (
          <AppRepoRow key={a.id} app={a} connected={connected} repos={repos.data} />
        ))}
      </ul>
      {connected && missing.some((a) => !suggestRepo(a, repos.data)) && (
        <div className="mt-2">
          <MissingRepoHint repos={repos.data} />
        </div>
      )}
      {connected && repos.isError && (
        <p className="mt-2 text-xs text-muted">{errorText(repos.error)}</p>
      )}
    </section>
  )
}

function AppRepoRow({
  app,
  connected,
  repos,
}: {
  app: App
  connected: boolean
  repos: GithubRepo[] | undefined
}) {
  const update = useUpdateApp(app.id)
  const suggestion = connected && !app.repo ? suggestRepo(app, repos) : null
  return (
    <li className="flex items-center gap-3 py-2">
      <div className="min-w-0 flex-1">
        <div className="truncate font-medium" title={app.name}>
          {app.name}
        </div>
        {app.repo ? (
          <div className="flex items-center gap-1.5 text-xs text-muted">
            <CircleCheck className="size-3.5 shrink-0 text-ok" aria-hidden />
            <span className="truncate font-mono">{app.repo}</span>
          </div>
        ) : suggestion ? (
          <div className="truncate text-xs text-muted">
            {LOOKS_LIKE}: <span className="font-mono text-fg">{suggestion}</span>
          </div>
        ) : (
          <div className="flex items-center gap-1.5 text-xs text-muted">
            <GitBranch className="size-3.5 shrink-0" aria-hidden /> No repo linked
          </div>
        )}
      </div>
      {!app.repo && suggestion && (
        <Button
          size="sm"
          variant="secondary"
          aria-label={`Link ${suggestion} to ${app.name}`}
          disabled={update.isPending}
          onClick={() =>
            update.mutate(
              { repo: suggestion },
              {
                onSuccess: () => toast.success(`${suggestion} linked to ${app.name}`),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          <Link2 /> Link
        </Button>
      )}
      {!app.repo && connected && (
        <Link
          to={repoSettings(app.id)}
          className="shrink-0 text-xs underline underline-offset-2"
          aria-label={`Pick ${app.name}’s repo in App settings`}
        >
          {suggestion ? 'Other repo' : 'Pick in App settings'}
        </Link>
      )}
    </li>
  )
}
