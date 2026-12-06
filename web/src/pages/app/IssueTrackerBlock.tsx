// The App settings block above GitHub issues: which tracker the app's findings go to (one per app).
// For Linear, Jira, Plane and Asana it also holds the switch, the lowest severity and the newest sync's line;
// GitHub keeps its own block below, which only shows while GitHub is picked. Moving to GitHub saves
// it turned off, since GitHub needs a private repo checked first. The API refuses a tracker that
// isn't connected. Admins only (AdminFieldset around it, the API refuses members).
// Uses: hooks (useUpdateApp), GithubIssuesBlock (lastSyncText), settingsLayout, Logo, ui/*, lib/unsaved,
// lib/utils. Used by: AppSettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { Logo } from '@/components/Logo'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { type LastSync, lastSyncText } from './GithubIssuesBlock'
import { Field, SettingsBlock } from './settingsLayout'

type Tracker = 'github' | 'linear' | 'jira' | 'plane' | 'asana'
type Floor = 'critical' | 'medium'

const NAMES: Record<Tracker, string> = {
  github: 'GitHub',
  linear: 'Linear',
  jira: 'Jira',
  plane: 'Plane',
  asana: 'Asana',
}

/** The tracker an app has picked; apps from before the picker use GitHub. */
export function savedTracker(app: App): Tracker {
  const t = app.issue_tracker as Tracker | undefined
  return t && t in NAMES ? t : 'github'
}

export function IssueTrackerBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const saved = savedTracker(app)
  const savedOn = saved !== 'github' && Boolean(app.github_issues)
  const savedFloor: Floor = app.github_issues_min_severity === 'medium' ? 'medium' : 'critical'
  const [tracker, setTracker] = useState<Tracker>(saved)
  const [on, setOn] = useState(savedOn)
  const [floor, setFloor] = useState<Floor>(savedFloor)
  const github = tracker === 'github'
  const dirty = tracker !== saved || (!github && (on !== savedOn || floor !== savedFloor))
  useUnsaved('Issue tracker', dirty)
  const name = NAMES[tracker]

  return (
    <SettingsBlock
      id="issue-tracker"
      title="Issue tracker"
      hint="Where this app’s findings become issues. One tracker per app."
      more={
        <>
          <p>
            One way, from SecFlash to the tracker, after each report: a new open finding at or above
            the severity gets an issue, fixed closes it, came back reopens it and ignored closes it
            as canceled. An issue someone closed there stays closed unless the finding comes back.
          </p>
          <p>
            Never secret values, raw evidence or personal data. At most 20 new issues and 50 updates
            per sync. Connect the tracker in Integrations first. Issues already opened in a tracker
            stay there when you pick another one.
          </p>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-4">
        <Field label="Send issues to" htmlFor="app-tracker">
          <Select
            id="app-tracker"
            value={tracker}
            onValueChange={(v) => setTracker(v as Tracker)}
            options={(Object.keys(NAMES) as Tracker[]).map((t) => ({
              value: t,
              label: NAMES[t],
              icon: <Logo name={NAMES[t]} bare className="size-4" />,
            }))}
          />
        </Field>
      </div>
      {!github && (
        <>
          <label className="flex cursor-pointer items-start gap-2.5 text-sm font-medium">
            <input
              type="checkbox"
              className="mt-0.5 size-4 cursor-pointer accent-brand"
              checked={on}
              onChange={(e) => setOn(e.target.checked)}
            />
            Open {name} issues for new findings
          </label>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Lowest severity" htmlFor="app-tracker-floor">
              <Select
                id="app-tracker-floor"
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
      {savedOn && tracker === saved && (
        <p className="text-xs text-muted">
          {lastSyncText(app.github_issues_last as LastSync | null | undefined)}
        </p>
      )}
      {(!github || dirty) && (
        <Button
          disabled={update.isPending || !dirty}
          onClick={() =>
            update.mutate(
              github
                ? { issue_tracker: 'github', github_issues: false }
                : {
                    issue_tracker: tracker,
                    github_issues: on,
                    github_issues_min_severity: floor,
                  },
              {
                onSuccess: () => toast.success(`${name} saved`),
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
