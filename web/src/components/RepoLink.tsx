// Linking an app to its GitHub repo outside App settings. RepoSelect is the repo dropdown shared
// with App settings (RepoBlock): the token's repos, with the likely one (lib/repoMatch) marked
// "Looks like this one", empty repos marked "(empty)" and never suggested, and, when the token
// sees only a few repos and none fits, a link to add the right one to the token's repository
// access (MissingRepoHint). RepoLinkInline is the New scan pop-up's version for an app with no repo:
// GitHub not connected → the token step right there (GithubGate), then the dropdown; a member →
// an admin has to link it (the API keeps repo admin only, app.services.roles); otherwise the
// dropdown, preselected to the likely repo, and a Link button that saves it the way RepoBlock
// does (PATCH /api/apps/:id). Nothing is linked until Link is pressed. The branch stays in App
// settings.
// The list holds the repos of every connected host (api/hooks-repos); a repo that isn't on GitHub
// carries its host in the dropdown's value and label (lib/repoHost).
// Uses: hooks (useUpdateApp), hooks-projects (the repo's type), hooks-repos (useRepos),
// GithubKeyStep (GithubGate), lib/repoHost,
// AdminOnly (useIsAdmin), lib/repoMatch, ui/*. Used by: NewScanSteps (SurfaceStep),
// AppSettingsBlocks (RepoBlock), integrations/GithubAppRepos.
import { ExternalLink, Lightbulb, Link2, Lock } from 'lucide-react'
import { Logo } from '@/components/Logo'
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useUpdateApp } from '@/api/hooks'
import type { GithubRepo } from '@/api/hooks-projects'
import { useRepos } from '@/api/hooks-repos'
import type { App } from '@/api/types'
import { useIsAdmin } from '@/components/AdminOnly'
import { GithubGate } from '@/components/GithubKeyStep'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { splitRepo } from '@/lib/repoHost'
import { suggestRepo } from '@/lib/repoMatch'
import { errorText } from '@/lib/utils'

/** The GitHub card in the Integrations pop-up, opened on top of the page you are on. */
export const GITHUB_CARD = '?integrations=github'
/** The GitHub repo block in an app's settings. */
export const repoSettings = (appId: number) => `/apps/${appId}/settings#github-repo`

/** A calm line for an app's header when it has no repo: "Repo: not linked · Link". */
export function RepoNotLinked({ appId }: { appId: number }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-muted">
      <Logo name="GitHub" bare />
      Repo: not linked ·
      <Link
        to={repoSettings(appId)}
        aria-label="Link a GitHub repo in App settings"
        className="text-fg underline underline-offset-2"
      >
        Link
      </Link>
    </span>
  )
}

/** The words under a dropdown when the picked repo is the suggested one. */
export const LOOKS_LIKE = 'Looks like this one'

export function RepoSelect({
  id,
  value,
  current,
  repos,
  loading,
  suggestion,
  disabled,
  onChange,
}: {
  id: string
  value: string
  /** The repo the app has now (kept as an option even when the token no longer lists it). */
  current?: string | null
  /** `label` is what the list shows when it isn't the value (a repo on another host). */
  repos: (GithubRepo & { label?: string })[] | undefined
  loading: boolean
  suggestion: string | null
  disabled?: boolean
  onChange: (repo: string) => void
}) {
  const pickedEmpty = repos?.some((r) => r.full_name === value && r.empty)
  const hint =
    value && value === suggestion && value !== current ? 'suggested' : pickedEmpty ? 'empty' : null
  return (
    <div className="space-y-1.5">
      <Select
        id={id}
        value={value}
        disabled={disabled || loading}
        search={(repos?.length ?? 0) > 8}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onValueChange={onChange}
      >
        <option value="">{loading ? 'Loading repos...' : 'No repo'}</option>
        {current && !repos?.some((r) => r.full_name === current) && (
          <option value={current}>{current}</option>
        )}
        {repos?.map((r) => (
          <option key={r.full_name} value={r.full_name}>
            {r.label ?? r.full_name}
            {r.private ? ' (private)' : ''}
            {r.empty ? ' (empty)' : ''}
          </option>
        ))}
      </Select>
      {hint === 'suggested' && (
        <p id={`${id}-hint`} className="inline-flex items-center gap-1.5 text-xs text-muted">
          <Lightbulb className="size-3.5" aria-hidden />
          {LOOKS_LIKE}: its name or website matches this app.
        </p>
      )}
      {hint === 'empty' && (
        <p id={`${id}-hint`} className="text-xs text-muted">
          This repo is empty: nothing to scan. Pick the repo that holds the site’s code.
        </p>
      )}
      {!loading && !current && !suggestion && <MissingRepoHint repos={repos} />}
    </div>
  )
}

/** GitHub's page where the token's repository access is changed. */
export const TOKEN_ACCESS_URL = 'https://github.com/settings/personal-access-tokens'
/** The token sees only a few repos: up to this many, a missing match likely means missing access. */
const FEW_REPOS = 10

/** For an app with no likely repo when the token sees only a few: the right one may not be in
 * the token's repository access yet. */
export function MissingRepoHint({ repos }: { repos: GithubRepo[] | undefined }) {
  if (!repos || repos.length > FEW_REPOS) return null
  return (
    <p className="text-xs text-muted">
      Don’t see the right repo?{' '}
      <a
        href={TOKEN_ACCESS_URL}
        target="_blank"
        rel="noreferrer noopener"
        className="inline-flex items-center gap-1 underline underline-offset-2"
      >
        Add it to your token’s repository access on GitHub
        <ExternalLink className="size-3" aria-hidden />
      </a>
    </p>
  )
}

/** The New scan pop-up's repo link for an app without one. */
export function RepoLinkInline({
  app,
  onLinked,
  onLeave,
}: {
  app: App
  /** Called after the repo is saved (the pop-up ticks Code). */
  onLinked?: () => void
  /** Called when a link leaves the pop-up for another page. */
  onLeave?: () => void
}) {
  const admin = useIsAdmin()
  if (!admin) {
    return (
      <p className="flex items-start gap-2 text-sm text-muted">
        <Lock className="mt-0.5 size-4 shrink-0" aria-hidden />
        <span>No repo linked to this app. An admin has to link it in App settings.</span>
      </p>
    )
  }
  return <AdminRepoLink app={app} onLinked={onLinked} onLeave={onLeave} />
}

function AdminRepoLink({
  app,
  onLinked,
  onLeave,
}: {
  app: App
  onLinked?: () => void
  onLeave?: () => void
}) {
  return (
    <GithubGate>
      <RepoPickForm app={app} onLinked={onLinked} onLeave={onLeave} />
    </GithubGate>
  )
}

function RepoPickForm({
  app,
  onLinked,
  onLeave,
}: {
  app: App
  onLinked?: () => void
  onLeave?: () => void
}) {
  const repos = useRepos()
  const update = useUpdateApp(app.id)
  const suggestion = suggestRepo(app, repos.data)
  // Until the person picks, follow the suggestion (it appears once the repos load).
  const [picked, setPicked] = useState<string | null>(null)
  const repo = picked ?? suggestion ?? ''

  if (repos.isError) {
    return (
      <p className="text-sm text-muted">
        {errorText(repos.error)}{' '}
        <Link to={GITHUB_CARD} onClick={onLeave} className="text-fg underline underline-offset-2">
          Open the GitHub card
        </Link>
      </p>
    )
  }
  return (
    <div className="space-y-2">
      <label htmlFor={`scan-repo-${app.id}`} className="block text-sm font-medium">
        Link this app’s repo
      </label>
      <div className="flex items-start gap-2">
        <div className="max-w-sm min-w-0 flex-1">
          <RepoSelect
            id={`scan-repo-${app.id}`}
            value={repo}
            repos={repos.data}
            loading={repos.isLoading}
            suggestion={suggestion}
            onChange={setPicked}
          />
        </div>
        <Button
          variant="secondary"
          disabled={!repo || update.isPending}
          onClick={() =>
            update.mutate(splitRepo(repo), {
              onSuccess: (a) => {
                toast.success(`${a.repo ?? repo} linked to ${app.name}`)
                onLinked?.()
              },
              onError: (e) => toast.error(errorText(e)),
            })
          }
        >
          <Link2 /> Link
        </Button>
      </div>
      <p className="text-xs text-muted">
        Read-only. The default branch is scanned; pick another in{' '}
        <Link to={repoSettings(app.id)} onClick={onLeave} className="underline underline-offset-2">
          App settings
        </Link>
        .
      </p>
    </div>
  )
}
