// RepoScopeCard (App settings, shown once a repo is connected): which files the code scan reports
// on, as include/exclude path globs, plus a note on the repo's own .secflashignore. Starts with
// sensible excludes (dependencies, build output, tests and fixtures) that Reset brings back.
// A block of App settings → Scanning.
// Uses: lib/unsaved, hooks (useUpdateApp), settingsLayout, ui/*. Used by: AppSettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import { useUpdateApp } from '@/api/hooks'
import type { App } from '@/api/types'
import { Button } from '@/components/ui/button'
import { Label, Textarea } from '@/components/ui/input'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { SettingsBlock } from './settingsLayout'

// Same list as core/repo_scope.py DEFAULT_REPO_EXCLUDE.
export const DEFAULT_REPO_EXCLUDE = [
  'node_modules',
  'vendor',
  'dist',
  'build',
  'test',
  'tests',
  '__tests__',
  'fixtures',
  'testdata',
  '__fixtures__',
  '__mocks__',
  '*.test.*',
  '*.spec.*',
  'spec',
  'fixture',
  '*_spec.*',
  '*_test.*',
].join('\n')

function Code({ children }: { children: React.ReactNode }) {
  return <code className="rounded-sm bg-raised px-1 py-0.5 font-mono text-xs">{children}</code>
}

export function RepoScopeCard({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const [include, setInclude] = useState(app.repo_include ?? '')
  const [exclude, setExclude] = useState(app.repo_exclude ?? '')
  const dirty = include !== (app.repo_include ?? '') || exclude !== (app.repo_exclude ?? '')
  useUnsaved('Repo scan scope', dirty)

  return (
    <SettingsBlock
      title="Repo scan scope"
      hint={`Which files in ${app.repo} the code scan reports on. Empty Include = the whole repo; an Exclude always wins.`}
      more={
        <>
          <p>
            One glob per line, like a <Code>.gitignore</Code>: <Code>node_modules</Code> matches
            that folder anywhere, <Code>/docs</Code> only at the root, <Code>*.min.js</Code> any
            such file.
          </p>
          <p>
            A <Code>.secflashignore</Code> file at the repo root adds to the excludes.
          </p>
          <p>
            Tests are excluded by default because they hold fake keys on purpose; a real key
            committed there is then not reported.
          </p>
          <p>
            Development files are always left out: <Code>.devcontainer</Code>,{' '}
            <Code>playwright</Code>, <Code>e2e</Code>, <Code>cypress</Code>, and compose files and
            Dockerfiles named dev, test or local. A leaked key of a known kind is still reported
            there. To scan one of these folders, name it under Include.
          </p>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-4">
        <div>
          <Label htmlFor="repo-inc" className="mb-1.5">
            Include
          </Label>
          <Textarea
            id="repo-inc"
            rows={6}
            className="font-mono"
            placeholder="Empty = the whole repo"
            value={include}
            onChange={(e) => setInclude(e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="repo-exc" className="mb-1.5">
            Exclude
          </Label>
          <Textarea
            id="repo-exc"
            rows={6}
            className="font-mono"
            value={exclude}
            onChange={(e) => setExclude(e.target.value)}
          />
        </div>
      </div>

      <div className="flex items-center gap-3">
        <Button
          disabled={update.isPending || !dirty}
          onClick={() =>
            update.mutate(
              { repo_include: include, repo_exclude: exclude },
              {
                onSuccess: (s) => {
                  setInclude(s.repo_include)
                  setExclude(s.repo_exclude)
                  toast.success('Repo scope saved')
                },
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          Save
        </Button>
        <Button
          variant="secondary"
          disabled={exclude === DEFAULT_REPO_EXCLUDE}
          onClick={() => setExclude(DEFAULT_REPO_EXCLUDE)}
        >
          Reset excludes
        </Button>
      </div>
    </SettingsBlock>
  )
}
