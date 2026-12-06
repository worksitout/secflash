// The forms of the Add app pop-up: AddAppForm for a site only (address, name, defaulting to the
// address's host, and project), SiteRepoForm for a site with its GitHub repo (one app that gets
// the site checks and the code scan) and RepoOnlyForm for a repo-only app. A repo is picked from
// the list of every connected host (GitHub, GitLab, Bitbucket: api/hooks-repos), searchable, or
// typed as owner/name for GitHub. With no repo host connected, the two repo
// forms show the token step in place (GithubGate) and move on once the token works. The project
// defaults to the one picked in the sidebar and is offered when there is more than one. Shows the
// server's refusal text (for example SSRF guard 422s); the server checks again. When the address
// belongs to an app in Trash, an admin gets a Restore button beside the message.
// Uses: hooks.useAddApp, hooks-trash (restore), hooks-projects (useProjects, useGithubRepos),
// GithubKeyStep (GithubGate), IntegrationsLink, lib/project, ui/input, ui/select, ui/button, sonner.
// Used by: AddAppDialog; hostOf also by DuplicateAppDialog and ChangeAddressDialog; the project
// picker (useTargetProject, ProjectField) also by the Cloud page's FindApps.
import { GitBranch, Lock, Plus } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useAddApp } from '@/api/hooks'
import { ApiError } from '@/api/client'
import { useRestoreFromTrash } from '@/api/hooks-trash'
import { useProjects } from '@/api/hooks-projects'
import { useRepos } from '@/api/hooks-repos'
import { useIsAdmin } from '@/components/AdminOnly'
import { GithubGate } from '@/components/GithubKeyStep'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useProject } from '@/lib/project'
import { splitRepo } from '@/lib/repoHost'
import { errorText } from '@/lib/utils'

/** The host of a typed address ("example.com" from "https://example.com/x"), or ''. */
export function hostOf(url: string): string {
  const raw = url.trim()
  if (!raw) return ''
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`).hostname
  } catch {
    return ''
  }
}

/** The name part of a typed repo ("postboard" from "owner/postboard" or a github.com link). */
export function repoNameOf(repo: string): string {
  const parts = splitRepo(repo)
    .repo.replace(/^https:\/\/github\.com\//, '')
    .replace(/\.git$/, '')
    .split('/')
    .filter(Boolean)
  return parts.length >= 2 ? parts[parts.length - 1] : ''
}

/** The project picker's state: the picked one, else the sidebar's, else the oldest. */
export function useTargetProject() {
  const projects = useProjects()
  const { projectId } = useProject()
  const [picked, setPicked] = useState<number | null>(null)
  const list = projects.data ?? []
  const oldest = list.reduce<number | null>((m, p) => (m === null || p.id < m ? p.id : m), null)
  return { list, target: picked ?? projectId ?? oldest, setPicked }
}

/** The project dropdown, shown once there is more than one project. */
export function ProjectField({
  id,
  state,
}: {
  id: string
  state: ReturnType<typeof useTargetProject>
}) {
  if (state.list.length < 2) return null
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>Project</Label>
      <Select id={id} value={state.target ?? ''} onValueChange={(v) => state.setPicked(Number(v))}>
        {state.list.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </Select>
    </div>
  )
}

/** After adding: a toast, the new app's Overview, and the pop-up closes. */
function useAdded(onDone?: () => void) {
  const navigate = useNavigate()
  return (app: { id: number; name: string }) => {
    toast.success(`${app.name} added`)
    onDone?.()
    void navigate(`/apps/${app.id}/overview`)
  }
}

/** The server's reason an app couldn't be added, and the id of the app in Trash that holds the
 * address, when that is the reason. */
function useAddError() {
  const [state, setState] = useState<{ error: string; trashedId: number | null }>({
    error: '',
    trashedId: null,
  })
  return {
    ...state,
    clear: () => setState({ error: '', trashedId: null }),
    say: (error: string) => setState({ error, trashedId: null }),
    fail: (err: unknown) => {
      const body = err instanceof ApiError ? (err.body as { trashed_app_id?: unknown }) : undefined
      setState({
        error: errorText(err, 'Could not add this app'),
        trashedId: typeof body?.trashed_app_id === 'number' ? body.trashed_app_id : null,
      })
    },
  }
}

function RestoreButton({ appId, onDone }: { appId: number; onDone?: () => void }) {
  const restore = useRestoreFromTrash()
  const navigate = useNavigate()
  if (!useIsAdmin()) return null
  return (
    <Button
      type="button"
      variant="secondary"
      size="sm"
      disabled={restore.isPending}
      onClick={() =>
        restore.mutate(
          { kind: 'app', id: appId },
          {
            onSuccess: () => {
              toast.success('App restored')
              onDone?.()
              void navigate(`/apps/${appId}/overview`)
            },
            onError: (e) => toast.error(errorText(e)),
          },
        )
      }
    >
      Restore it
    </Button>
  )
}

function Footer({
  pending,
  failure,
  back,
  onDone,
}: {
  pending: boolean
  failure: { error: string; trashedId: number | null }
  back?: React.ReactNode
  onDone?: () => void
}) {
  const { error, trashedId } = failure
  return (
    <>
      {error && (
        <div className="flex items-center justify-between gap-3">
          <p role="alert" className="text-sm text-critical">
            {error}
          </p>
          {trashedId !== null && <RestoreButton appId={trashedId} onDone={onDone} />}
        </div>
      )}
      <div className="flex items-center justify-between gap-2">
        <div>{back}</div>
        <Button type="submit" disabled={pending}>
          <Plus /> Add app
        </Button>
      </div>
    </>
  )
}

export function AddAppForm({
  autoFocus = false,
  onDone,
  footer,
}: {
  autoFocus?: boolean
  onDone?: () => void
  /** Extra buttons left of Add app. */
  footer?: React.ReactNode
}) {
  const [url, setUrl] = useState('')
  const [name, setName] = useState('')
  const failure = useAddError()
  const add = useAddApp()
  const project = useTargetProject()
  const added = useAdded(onDone)

  function submit(e: React.FormEvent) {
    e.preventDefault()
    failure.clear()
    add.mutate(
      { url: url.trim(), name: name.trim(), projectId: project.target },
      { onSuccess: added, onError: failure.fail },
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="add-url">Address</Label>
        <Input
          id="add-url"
          placeholder="https://example.com"
          autoFocus={autoFocus}
          required
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="font-mono"
        />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="add-name">Name</Label>
        <Input
          id="add-name"
          placeholder={hostOf(url) || 'Name'}
          maxLength={255}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <ProjectField id="add-project" state={project} />
      <Footer pending={add.isPending} failure={failure} back={footer} onDone={onDone} />
    </form>
  )
}

export function RepoOnlyForm({
  onDone,
  footer,
}: {
  onDone?: () => void
  footer?: React.ReactNode
}) {
  return (
    <GithubGate footer={footer} autoFocus>
      <RepoFields onDone={onDone} footer={footer} />
    </GithubGate>
  )
}

/** Private repos get a lock, the rest the branch mark, so the two tell apart at a glance. */
function repoIcon(isPrivate: boolean) {
  const Icon = isPrivate ? Lock : GitBranch
  return <Icon className="size-4 text-muted" aria-hidden />
}

/** The repo dropdown: the token's repos, searchable, or one typed as owner/name. When the token
 * reaches no repos, a line under it links to the GitHub card (the pop-up closes on the way, so
 * two pop-ups never stack); when the list couldn't be loaded, the server's reason shows. Typing
 * owner/name works in both cases. */
function RepoField({
  value,
  onChange,
  onLeave,
}: {
  value: string
  onChange: (repo: string) => void
  /** Closes the pop-up this field is in, when the link to the GitHub card is followed. */
  onLeave?: () => void
}) {
  const repos = useRepos()
  const failed = Boolean(repos.error)
  const none = !repos.isLoading && !failed && repos.data?.length === 0
  return (
    <div className="space-y-1.5">
      <Label htmlFor="add-repo">Repo</Label>
      <Select
        id="add-repo"
        search
        allowCustom
        searchPlaceholder="Search, or type owner/name"
        placeholder={repos.isLoading ? 'Loading repos...' : 'Pick a repo'}
        value={value}
        onValueChange={onChange}
        className="font-mono"
        options={(repos.data ?? []).map((r) => ({
          value: r.full_name,
          label: r.label || r.full_name,
          icon: repoIcon(Boolean(r.private)),
        }))}
      />
      {none && (
        <p className="text-sm text-muted">
          No repos found. Add some{' '}
          <IntegrationsLink
            id="github"
            onClick={onLeave}
            className="text-fg underline underline-offset-4"
          >
            here
          </IntegrationsLink>
          .
        </p>
      )}
      {failed && (
        <p role="alert" className="text-sm text-critical">
          {errorText(repos.error, 'Could not load the repos')}
        </p>
      )}
    </div>
  )
}

/** A site and its GitHub repo, added as one app in one request: nothing is added when either
 * the address or the repo is refused. */
export function SiteRepoForm({
  onDone,
  footer,
}: {
  onDone?: () => void
  footer?: React.ReactNode
}) {
  return (
    <GithubGate footer={footer} autoFocus>
      <SiteRepoFields onDone={onDone} footer={footer} />
    </GithubGate>
  )
}

function SiteRepoFields({ onDone, footer }: { onDone?: () => void; footer?: React.ReactNode }) {
  const [url, setUrl] = useState('')
  const [repo, setRepo] = useState('')
  const [name, setName] = useState('')
  const failure = useAddError()
  const add = useAddApp()
  const project = useTargetProject()
  const added = useAdded(onDone)

  function submit(e: React.FormEvent) {
    e.preventDefault()
    failure.clear()
    if (!repo.trim()) {
      failure.say('Pick a repo first.')
      return
    }
    const picked = splitRepo(repo)
    add.mutate(
      {
        url: url.trim(),
        repo: picked.repo,
        repoHost: picked.repo_host,
        name: name.trim(),
        projectId: project.target,
      },
      { onSuccess: added, onError: failure.fail },
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="add-site-url">Address</Label>
        <Input
          id="add-site-url"
          placeholder="https://example.com"
          required
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="font-mono"
        />
      </div>
      <RepoField value={repo} onChange={setRepo} onLeave={onDone} />
      <div className="space-y-1.5">
        <Label htmlFor="add-site-name">Name</Label>
        <Input
          id="add-site-name"
          placeholder={hostOf(url) || 'Name'}
          maxLength={255}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <ProjectField id="add-site-project" state={project} />
      <Footer pending={add.isPending} failure={failure} back={footer} onDone={onDone} />
    </form>
  )
}

function RepoFields({ onDone, footer }: { onDone?: () => void; footer?: React.ReactNode }) {
  const [repo, setRepo] = useState('')
  const [name, setName] = useState('')
  const failure = useAddError()
  const add = useAddApp()
  const project = useTargetProject()
  const added = useAdded(onDone)

  function submit(e: React.FormEvent) {
    e.preventDefault()
    failure.clear()
    if (!repo.trim()) {
      failure.say('Pick a repo first.')
      return
    }
    const picked = splitRepo(repo)
    add.mutate(
      {
        repo: picked.repo,
        repoHost: picked.repo_host,
        name: name.trim(),
        projectId: project.target,
      },
      { onSuccess: added, onError: failure.fail },
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <RepoField value={repo} onChange={setRepo} onLeave={onDone} />
      <div className="space-y-1.5">
        <Label htmlFor="add-repo-name">Name</Label>
        <Input
          id="add-repo-name"
          placeholder={repoNameOf(repo) || 'Name'}
          maxLength={255}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <ProjectField id="add-repo-project" state={project} />
      <Footer pending={add.isPending} failure={failure} back={footer} onDone={onDone} />
    </form>
  )
}
