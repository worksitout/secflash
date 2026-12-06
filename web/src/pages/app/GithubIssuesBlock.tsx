// The App settings block under GitHub repo: "Open GitHub issues for new findings" with the lowest
// severity (critical only, or medium and up) and the repo they go to: the app's linked repo, or
// another one picked here (an app with no GitHub repo of its own, or one repo for every app's
// issues). Off by default; only for a private repo (a public repo's issues are public, so the
// switch stays off and points to GitHub's private security advisories), and the API checks it
// again. Shows a pause (the repo turned public) and the newest sync's counts or error. Admins
// only (AdminFieldset around it, the API refuses members).
// Uses: hooks (useUpdateApp), hooks-projects (useGithubRepos), settingsLayout, ui/*, lib/unsaved,
// lib/utils. Used by: AppSettingsPage, IssueTrackerBlock (lastSyncText).
import { ExternalLink, Lock } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { useGithubRepos } from '@/api/hooks-projects'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { githubRepo } from '@/lib/repoHost'
import { useUnsaved } from '@/lib/unsaved'
import { dateTime, errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

type Floor = 'critical' | 'medium'

export interface LastSync {
  at?: string
  opened?: number
  closed?: number
  reopened?: number
  waiting?: number
  error?: string | null
  paused?: boolean
}

/** One line about the newest sync: what it did, or why it stopped. */
export function lastSyncText(last: LastSync | null | undefined): string {
  if (!last?.at) return 'No sync yet: the first one runs after the next report.'
  const when = dateTime(last.at)
  if (last.error) return `Last sync ${when} stopped: ${last.error}`
  const parts = [
    last.opened ? `opened ${last.opened}` : '',
    last.closed ? `closed ${last.closed}` : '',
    last.reopened ? `reopened ${last.reopened}` : '',
  ].filter(Boolean)
  const did = parts.length ? parts.join(', ') : 'nothing to change'
  const wait = last.waiting ? `; ${last.waiting} wait for the next sync` : ''
  return `Last sync ${when}: ${did}${wait}.`
}

export function GithubIssuesBlock({ app }: { app: App }) {
  const repos = useGithubRepos()
  const update = useUpdateApp(app.id)
  const savedOn = Boolean(app.github_issues)
  const savedFloor: Floor = app.github_issues_min_severity === 'medium' ? 'medium' : 'critical'
  const savedRepo = app.issues_repo ?? ''
  const [on, setOn] = useState(savedOn)
  const [floor, setFloor] = useState<Floor>(savedFloor)
  const [picked, setPicked] = useState(savedRepo)
  const dirty = on !== savedOn || floor !== savedFloor || picked !== savedRepo
  useUnsaved('GitHub issues', dirty)
  // Where the issues go: the repo picked for them, else the app's linked repo.
  const linked = githubRepo(app)
  const target = picked || linked
  const known = repos.data?.find((r) => r.full_name === target)
  // Public: can't be turned on (an issue there is public). Unknown (still loading, or the list
  // failed): the API decides on Save.
  const isPublic = known ? !known.private : false
  const blocked = isPublic && !savedOn
  const last = app.github_issues_last as LastSync | null | undefined
  const repoField = (
    <div className="grid grid-cols-2 gap-4">
      <Field label="Repo for the issues" htmlFor="app-gh-issues-repo">
        <Select
          id="app-gh-issues-repo"
          search
          allowCustom
          searchPlaceholder="Search, or type owner/name"
          placeholder={
            linked
              ? `${linked} (the linked repo)`
              : repos.isLoading
                ? 'Loading repos...'
                : 'Pick a private repo'
          }
          value={picked}
          onValueChange={setPicked}
          className="font-mono"
          options={(repos.data ?? [])
            .filter((r) => r.private)
            .map((r) => ({
              value: r.full_name,
              label: r.full_name,
              icon: <Lock className="size-3.5 text-muted" aria-hidden />,
            }))}
        />
      </Field>
      {picked && linked && (
        <div className="flex items-end">
          <Button variant="ghost" onClick={() => setPicked('')}>
            Use the linked repo
          </Button>
        </div>
      )}
    </div>
  )

  return (
    <SettingsBlock
      id="github-issues"
      title="GitHub issues"
      hint="Opens a GitHub issue in the repo for each new finding, and closes it once fixed."
      more={
        <>
          <p>
            One way, from SecFlash to GitHub, after each report: a new open finding at or above the
            severity gets an issue with what was found, where, why it matters and how to fix it.
            Fixed closes it with a comment, came back reopens it, ignored or expected closes it as
            not planned. An issue someone closed on GitHub stays closed unless the finding comes
            back.
          </p>
          <p>
            Never secret values, raw evidence or personal data: a key finding names only the key’s
            type and where it is. At most 20 new issues per sync; the rest follow with the next
            report. Each gets the label <span className="font-mono">secflash</span>.
          </p>
          <p>
            Private repos only, checked before every sync: if the repo turns public, the sync pauses
            and you get an alert. The GitHub token needs one more permission for this: Issues, Read
            and write.
          </p>
          <p>
            The issues go to the app’s linked repo unless you pick another one here, for an app with
            no GitHub repo of its own or to keep every app’s issues in one private repo. The token
            must reach that repo too.
          </p>
        </>
      }
    >
      {repoField}
      {blocked ? (
        <div className="space-y-1 text-sm">
          <p>
            {target} is public. GitHub issues on a public repo are public too, so they would show
            this app’s weak spots to anyone. Use GitHub’s private security advisories for it
            instead, make the repo private, or pick a private repo for the issues.
          </p>
          <a
            href={`https://github.com/${target}/security/advisories`}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 underline underline-offset-2"
          >
            Security advisories for {target} <ExternalLink className="size-3" aria-hidden />
          </a>
        </div>
      ) : (
        <>
          <label className="flex cursor-pointer items-start gap-2.5 text-sm font-medium">
            <input
              type="checkbox"
              className="mt-0.5 size-4 cursor-pointer accent-brand"
              checked={on}
              disabled={!target}
              onChange={(e) => setOn(e.target.checked)}
            />
            Open GitHub issues for new findings
          </label>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Lowest severity" htmlFor="app-gh-floor">
              <Select
                id="app-gh-floor"
                value={floor}
                disabled={!on}
                onValueChange={(v) => setFloor(v as Floor)}
              >
                <option value="critical">Critical only</option>
                <option value="medium">Medium and up</option>
              </Select>
            </Field>
          </div>
        </>
      )}
      {app.github_issues_paused && (
        <p className="text-sm text-medium">Paused: {app.github_issues_paused}</p>
      )}
      {savedOn && <p className="text-xs text-muted">{lastSyncText(last)}</p>}
      {!(blocked && picked === savedRepo) && (
        <Button
          disabled={update.isPending || !dirty}
          onClick={() =>
            update.mutate(
              {
                github_issues: blocked ? false : on,
                github_issues_min_severity: floor,
                ...(picked !== savedRepo ? { issues_repo: picked } : {}),
              },
              {
                onSuccess: () => toast.success(on ? 'GitHub issues on' : 'GitHub issues off'),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          Save
        </Button>
      )}
    </SettingsBlock>
  )
}
