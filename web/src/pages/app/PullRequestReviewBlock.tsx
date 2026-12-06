// The App settings block under GitHub issues: "Review pull requests" with the severity that fails
// the check (critical, or medium and up). Off by default; only for a private repo (a comment on a
// public repo is public, so the switch stays off), and the API checks it again. Shows a pause (the
// repo turned public) and the newest review's outcome, with what the token couldn't write to the
// pull request. Admins only (AdminFieldset around it, the API refuses members).
// Uses: hooks (useUpdateApp), hooks-projects (useGithubRepos), settingsLayout, ui/*, lib/unsaved,
// lib/utils. Used by: AppSettingsPage.
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { useGithubRepos } from '@/api/hooks-projects'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { githubRepo, hostName } from '@/lib/repoHost'
import { useUnsaved } from '@/lib/unsaved'
import { dateTime, errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

type Floor = 'critical' | 'medium'

interface LastReview {
  at?: string
  number?: number
  verdict?: string
  error?: string
}

/** One line about the newest review: how it ended. */
function lastReviewText(last: LastReview | null | undefined): string {
  if (!last?.at) return 'No review yet: the first one runs on the next pull request.'
  const which = `Last review ${dateTime(last.at)}, pull request #${last.number}`
  if (!last.verdict) return `${which}: couldn’t run.`
  return `${which}: ${last.verdict === 'fail' ? 'failed' : 'passed'}.`
}

export function PullRequestReviewBlock({ app }: { app: App }) {
  const repo = githubRepo(app) // pull requests are read on GitHub only
  const repos = useGithubRepos(Boolean(repo))
  const update = useUpdateApp(app.id)
  const savedOn = Boolean(app.pr_review)
  const savedFloor: Floor = app.pr_review_fail_on === 'medium' ? 'medium' : 'critical'
  const [on, setOn] = useState(savedOn)
  const [floor, setFloor] = useState<Floor>(savedFloor)
  const dirty = on !== savedOn || floor !== savedFloor
  useUnsaved('Pull request reviews', dirty)
  const known = repos.data?.find((r) => r.full_name === app.repo)
  // Public: can't be turned on. Unknown (still loading, or the list failed): the API decides.
  const blocked = (known ? !known.private : false) && !savedOn
  const last = app.pr_review_last as LastReview | null | undefined

  if (!repo)
    return (
      <SettingsBlock id="pull-request-reviews" title="Pull request reviews">
        <p className="text-sm text-muted">
          {app.repo
            ? `Pull requests are reviewed on GitHub only. This app’s repo is on ${hostName(app)}.`
            : 'Link a private GitHub repo above to turn this on.'}
        </p>
      </SettingsBlock>
    )

  return (
    <SettingsBlock
      id="pull-request-reviews"
      title="Pull request reviews"
      more={
        <>
          <p>
            On each pull request into this app’s branch, SecFlash looks only at what the change
            adds: keys in the new commits, risky code on the changed lines, packages added, removed
            or moved a major version, and known holes or malicious packages among the new ones. It
            reads the code and never runs it.
          </p>
          <p>
            The pull request gets a commit status (SecFlash), one summary comment that is updated
            with each push, and comments on up to 10 changed lines. Never secret values or evidence.
            The result also shows under Monitoring, Repo updates.
          </p>
          <p>
            Private repos only, checked before every review: if the repo turns public, reviews pause
            and you get an alert. It needs the{' '}
            <Link to="/settings/integrations?open=github-webhook">webhook</Link> sending Pull
            requests events, and two more token permissions: Commit statuses and Pull requests, both
            Read and write. Without them the review still runs and shows in SecFlash.
          </p>
        </>
      }
    >
      {blocked ? (
        <p className="text-sm">
          {app.repo} is public. A review comment on a public repo is public too, so it would show
          this app’s weak spots to anyone. Make the repo private to turn this on.
        </p>
      ) : (
        <>
          <label className="flex cursor-pointer items-start gap-2.5 text-sm font-medium">
            <input
              type="checkbox"
              className="mt-0.5 size-4 cursor-pointer accent-brand"
              checked={on}
              onChange={(e) => setOn(e.target.checked)}
            />
            Review pull requests
          </label>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Fail the check at" htmlFor="app-pr-floor">
              <Select
                id="app-pr-floor"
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
      {app.pr_review_paused && (
        <p className="text-sm text-medium">Paused: {app.pr_review_paused}</p>
      )}
      {savedOn && last?.error && <p className="text-sm text-medium">{last.error}</p>}
      {savedOn && <p className="text-xs text-muted">{lastReviewText(last)}</p>}
      {!blocked && (
        <Button
          disabled={update.isPending || !dirty}
          onClick={() =>
            update.mutate(
              { pr_review: on, pr_review_fail_on: floor },
              {
                onSuccess: () =>
                  toast.success(on ? 'Pull request reviews on' : 'Pull request reviews off'),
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
