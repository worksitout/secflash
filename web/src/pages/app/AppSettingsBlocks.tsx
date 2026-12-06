// The App settings blocks that aren't their own file: name and address (Change address for
// admins, ChangeAddressDialog), project, monitoring (Pause also stops uptime), schedule and ports,
// GitHub repo, DKIM selectors, Duplicate app and Delete app.
// Each saves only its own fields through PATCH /api/apps/:id (or its action), and tells the page's
// unsaved-changes guard (lib/unsaved) while it holds edits.
// The repo block starts on the likely repo (lib/repoMatch) when none is linked yet.
// Uses: hooks, hooks-projects, RepoLink (RepoSelect), DuplicateAppDialog, lib/repoMatch,
// lib/schedules, lib/uptime (checkEvery), settingsLayout, ui/*. Used by: AppSettingsPage.
import { Pause, Play, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useAppAction, useDeleteApp, useUpdateApp } from '@/api/hooks'
import { useProjects } from '@/api/hooks-projects'
import { useRepos } from '@/api/hooks-repos'
import { useIsAdmin } from '@/components/AdminOnly'
import { DuplicateAppButton } from '@/components/DuplicateAppDialog'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { GITHUB_CARD, RepoSelect } from '@/components/RepoLink'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { hostName, repoValue, splitRepo } from '@/lib/repoHost'
import { suggestRepo } from '@/lib/repoMatch'
import { nextRun, scheduleOptions } from '@/lib/schedules'
import { LEAVE_ANYWAY, useUnsaved } from '@/lib/unsaved'
import { checkEvery } from '@/lib/uptime'
import { dateTime, errorText } from '@/lib/utils'
import { ChangeAddressButton } from './ChangeAddressDialog'
import { Field, SettingsBlock } from './settingsLayout'

const list = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)

function saved(done: string) {
  return { onSuccess: () => toast.success(done), onError: (e: Error) => toast.error(errorText(e)) }
}

/** What the schedule runs, and when the next scheduled scan is due (one line). */
export function scheduleHint(app: App, hours: number): string {
  const base = 'A full report of the safe checks.'
  if (hours <= 0) return base
  const next = nextRun(app.last_scan_at, hours)
  if (!next) return `${base} Starts after the first report you run yourself.`
  return `${base} Next: ${dateTime(next.toISOString())}.`
}

/** The rest of the schedule's help, behind "How it works". */
const SCHEDULE_MORE =
  'Attack-style checks never run on a schedule. New or worse issues and score drops alert you.'

export function NameBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const admin = useIsAdmin()
  const [name, setName] = useState(app.name)
  useUnsaved('Name and address', name !== app.name)
  return (
    <SettingsBlock title="Name and address">
      <div className="grid grid-cols-2 gap-4">
        <Field label="Name" htmlFor="app-name">
          <Input id="app-name" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {app.url ? (
          <Field
            label="Address"
            htmlFor="app-url"
            hint={
              admin
                ? 'Moved to a new domain? Change address. To check another site, add a new app.'
                : 'An admin can change the address. To check another site, add a new app.'
            }
          >
            <Input id="app-url" className="font-mono" value={app.url} readOnly />
          </Field>
        ) : (
          <Field label="Address" htmlFor="app-url" hint="Repo only: no website.">
            <Input id="app-url" className="font-mono" value="" placeholder="None" readOnly />
          </Field>
        )}
      </div>
      <div className="flex gap-2">
        <Button
          disabled={update.isPending || !name.trim() || name === app.name}
          onClick={() => update.mutate({ name: name.trim() }, saved('Name saved'))}
        >
          Save
        </Button>
        {admin && <ChangeAddressButton app={app} />}
      </div>
    </SettingsBlock>
  )
}

export function ProjectBlock({ app }: { app: App }) {
  const projects = useProjects()
  const update = useUpdateApp(app.id)
  const [target, setTarget] = useState(app.project_id)
  useUnsaved('Project', target !== app.project_id)
  const all = projects.data ?? []
  return (
    <SettingsBlock
      title="Project"
      hint={
        all.length < 2
          ? 'Create another project with the switcher at the top of the sidebar.'
          : undefined
      }
    >
      <div className="grid grid-cols-2 items-end gap-4">
        <Field label="Belongs to" htmlFor="app-project">
          <Select id="app-project" value={target} onValueChange={(v) => setTarget(Number(v))}>
            {all.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
        </Field>
        <div>
          <Button
            variant="secondary"
            disabled={update.isPending || target === app.project_id}
            onClick={() => update.mutate({ project_id: target }, saved('App moved'))}
          >
            Move
          </Button>
        </div>
      </div>
    </SettingsBlock>
  )
}

export function MonitoringBlock({ app }: { app: App }) {
  const pause = useAppAction('pause')
  const resume = useAppAction('resume')
  const paused = app.status === 'paused'
  const state = paused
    ? 'Paused: nothing is checked, neither uptime nor scheduled reports.'
    : app.status === 'pending'
      ? 'Pending: approve the app on the Apps page before anything checks it.'
      : app.schedule_hours > 0
        ? `Active: uptime is watched ${checkEvery(app.uptime_minutes)} and scheduled reports run.`
        : `Active: uptime is watched ${checkEvery(app.uptime_minutes)}; scheduled reports are off.`
  return (
    <SettingsBlock
      title="Monitoring"
      hint="Pause stops uptime monitoring and scheduled reports for this app, and no report can start."
      more="Its issues and history stay. Resume picks up where it left off."
    >
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm">{state}</p>
        {app.status !== 'pending' && (
          <Button
            variant="secondary"
            disabled={pause.isPending || resume.isPending}
            onClick={() =>
              (paused ? resume : pause).mutate(app.id, {
                onError: (e) => toast.error(errorText(e)),
              })
            }
          >
            {paused ? <Play /> : <Pause />}
            {paused ? 'Resume' : 'Pause'}
          </Button>
        )}
      </div>
    </SettingsBlock>
  )
}

export function ScheduleBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const [hours, setHours] = useState(app.schedule_hours)
  const [ports, setPorts] = useState(app.allowed_ports.join(', '))
  const [error, setError] = useState('')
  const dirty = hours !== app.schedule_hours || ports !== app.allowed_ports.join(', ')
  useUnsaved('Schedule and ports', dirty)

  function save() {
    const nums = list(ports).map(Number)
    if (nums.some((p) => !Number.isInteger(p))) {
      setError('Ports are numbers, like 8080')
      return
    }
    setError('')
    update.mutate(
      { schedule_hours: hours, allowed_ports: nums },
      {
        onSuccess: (s) => {
          setPorts(s.allowed_ports.join(', '))
          toast.success('Settings saved')
        },
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  return (
    <SettingsBlock title="Schedule and ports" hint={scheduleHint(app, hours)} more={SCHEDULE_MORE}>
      <div className="grid grid-cols-2 gap-4">
        <Field label="Scheduled reports" htmlFor="app-schedule">
          <Select id="app-schedule" value={hours} onValueChange={(v) => setHours(Number(v))}>
            {scheduleOptions(app.schedule_hours).map((o) => (
              <option key={o.hours} value={o.hours}>
                {o.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field
          label="Extra allowed ports"
          htmlFor="app-ports"
          hint={error ? undefined : 'Other than 80 and 443. Separate with commas.'}
        >
          <Input
            id="app-ports"
            className="font-mono"
            placeholder="8080, 8443"
            value={ports}
            aria-invalid={error ? true : undefined}
            onChange={(e) => setPorts(e.target.value)}
          />
          {error && <p className="text-xs text-critical">{error}</p>}
        </Field>
      </div>
      <Button disabled={update.isPending || !dirty} onClick={save}>
        Save
      </Button>
    </SettingsBlock>
  )
}

export function RepoBlock({ app }: { app: App }) {
  const repos = useRepos()
  const update = useUpdateApp(app.id)
  // With no repo yet, the dropdown starts on the likely one (lib/repoMatch). It is only saved
  // with Save, and doesn't count as an unsaved edit until the person picks something.
  const suggestion = app.repo ? null : suggestRepo(app, repos.data)
  const [picked, setPicked] = useState<string | null>(null)
  // The dropdown's value says the host too, for a repo that isn't on GitHub (lib/repoHost).
  const current = app.repo ? repoValue(app.repo_host, app.repo) : null
  const repo = picked ?? current ?? suggestion ?? ''
  const [branch, setBranch] = useState(app.repo_branch ?? '')
  const known = repos.data?.find((r) => r.full_name === repo)
  const branchEdited = branch !== (app.repo_branch ?? '')
  const dirty = repo !== (current ?? '') || branchEdited
  // The block is named after the host of the linked repo; GitHub while none is linked.
  const title = `${app.repo ? hostName(app) : 'GitHub'} repo`
  useUnsaved(title, dirty && (picked !== null || branchEdited))

  return (
    <SettingsBlock
      id="github-repo"
      title={title}
      hint="Used by the code scan."
      more={
        <>
          <p>
            Read-only, through the token of the repo’s host in Integrations: GitHub, GitLab or
            Bitbucket.
          </p>
          <p>
            With no repo linked yet, the list starts on the repo whose name or website matches this
            app; nothing is linked until you press Save. The branch is optional: the default branch
            is scanned otherwise.
          </p>
        </>
      }
    >
      {repos.isError ? (
        <p className="text-sm">
          {errorText(repos.error)}{' '}
          <Link to={GITHUB_CARD} className="underline underline-offset-2">
            Open the GitHub card
          </Link>
        </p>
      ) : (
        <>
          <div className="grid grid-cols-2 items-start gap-4">
            <Field label="Repo" htmlFor="app-repo">
              <RepoSelect
                id="app-repo"
                value={repo}
                current={current}
                repos={repos.data}
                loading={repos.isLoading}
                suggestion={suggestion}
                onChange={setPicked}
              />
            </Field>
            <Field label="Branch" htmlFor="app-branch">
              <Input
                id="app-branch"
                placeholder={known?.default_branch ?? 'default branch'}
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
              />
            </Field>
          </div>
          <Button
            disabled={update.isPending || !dirty}
            onClick={() =>
              update.mutate(
                { ...splitRepo(repo), repo_branch: repo ? branch : '' },
                saved(repo ? 'Repo connected' : 'Repo removed'),
              )
            }
          >
            Save
          </Button>
        </>
      )}
    </SettingsBlock>
  )
}

export function DkimBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const [value, setValue] = useState(app.dkim_selectors.join(', '))
  useUnsaved('DKIM selectors', value !== app.dkim_selectors.join(', '))
  return (
    <SettingsBlock
      title="DKIM selectors"
      hint="Add your email provider's own DKIM selectors, for example google or selector1."
      more="The email check looks for DKIM keys at the common selectors; the ones you add here are checked too."
    >
      <div className="grid grid-cols-2 gap-4">
        <Field label="Selectors" htmlFor="app-dkim" hint="Separate with commas.">
          <Input
            id="app-dkim"
            className="font-mono"
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        </Field>
      </div>
      <Button
        disabled={update.isPending || value === app.dkim_selectors.join(', ')}
        onClick={() => update.mutate({ dkim_selectors: list(value) }, saved('Selectors saved'))}
      >
        Save
      </Button>
    </SettingsBlock>
  )
}

export function DuplicateBlock({ app }: { app: App }) {
  return (
    <SettingsBlock
      title="Duplicate app"
      hint="A new app at another address with these settings, for a staging copy or a second region."
      more={
        <>
          <p>
            Copied: pages to scan (moved to the new address; a page on another address is left out),
            scan scope, GitHub repo and branch, repo scope, test login and custom request header
            (still encrypted), schedule and ports, API files, load test defaults, DKIM selectors,
            preview patterns, and the alert channel rules that list this app.
          </p>
          <p>
            Not copied: issues, reports, uptime history and SBOMs. A member's copy takes only the
            name, project and DKIM selectors.
          </p>
        </>
      }
    >
      <DuplicateAppButton app={app} />
    </SettingsBlock>
  )
}

export function DeleteBlock({ app }: { app: App }) {
  const navigate = useNavigate()
  const del = useDeleteApp()
  const [confirm, setConfirm] = useState(false)
  return (
    <SettingsBlock title="Delete app">
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-muted">
          Moves the app, with its scans and issues, to Trash. You can restore it for 30 days.
        </p>
        <Button variant="destructive" onClick={() => setConfirm(true)}>
          <Trash2 /> Delete app
        </Button>
      </div>
      <Dialog open={confirm} onOpenChange={setConfirm}>
        <DialogContent>
          <DialogTitle>Delete {app.name}?</DialogTitle>
          <DialogDescription>
            {app.host ?? app.name} stops being checked. Its scans and issues stay in Trash for 30
            days, and an admin can restore them from Settings → Trash.
          </DialogDescription>
          <div className="mt-5 flex justify-end gap-2">
            <DialogClose asChild>
              <Button variant="ghost">Cancel</Button>
            </DialogClose>
            <Button
              variant="destructive"
              disabled={del.isPending}
              onClick={() =>
                del.mutate(app.id, {
                  onSuccess: () => {
                    toast.success(`${app.name} moved to Trash`)
                    void navigate('/apps', { replace: true, state: LEAVE_ANYWAY })
                  },
                  onError: (e) => toast.error(errorText(e)),
                })
              }
            >
              Delete app
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </SettingsBlock>
  )
}
