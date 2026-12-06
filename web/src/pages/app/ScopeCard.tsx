// ScopeCard (App settings): the website scan scope, include/exclude URL path globs (one per line)
// that every check loading or crawling pages obeys. Empty include = the whole app; an exclude
// always wins. Fixed probes for leaked files (.env, .git, debug pages) are not limited by it.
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

function Code({ children }: { children: React.ReactNode }) {
  return <code className="rounded-sm bg-raised px-1 py-0.5 font-mono text-xs">{children}</code>
}

export function ScopeCard({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const [include, setInclude] = useState(app.scope_include ?? '')
  const [exclude, setExclude] = useState(app.scope_exclude ?? '')
  const dirty = include !== (app.scope_include ?? '') || exclude !== (app.scope_exclude ?? '')
  useUnsaved('Website scan scope', dirty)

  return (
    <SettingsBlock
      title="Website scan scope"
      hint="Which paths the checks may touch. Empty Include = the whole app; an Exclude always wins."
      more={
        <>
          <p>
            Limits which paths the page visit, headers, speed, ZAP and load test may touch, and
            which API calls the RE checks probe.
          </p>
          <p>
            One path glob per line, for example <Code>/shop/*</Code>, <Code>/logout</Code>, or{' '}
            <Code>/</Code> for the home page only.
          </p>
          <p>
            Checks for leaked files such as <Code>/.env</Code> always run. Issues on excluded pages
            stay as they were; they are not marked fixed.
          </p>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-4">
        <div>
          <Label htmlFor="scope-inc" className="mb-1.5">
            Include
          </Label>
          <Textarea
            id="scope-inc"
            rows={5}
            className="font-mono"
            placeholder="Empty = the whole app"
            value={include}
            onChange={(e) => setInclude(e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="scope-exc" className="mb-1.5">
            Exclude
          </Label>
          <Textarea
            id="scope-exc"
            rows={5}
            className="font-mono"
            placeholder="/logout&#10;/admin/*"
            value={exclude}
            onChange={(e) => setExclude(e.target.value)}
          />
        </div>
      </div>

      <Button
        disabled={update.isPending || !dirty}
        onClick={() =>
          update.mutate(
            { scope_include: include, scope_exclude: exclude },
            {
              onSuccess: (s) => {
                setInclude(s.scope_include)
                setExclude(s.scope_exclude)
                toast.success('Scan scope saved')
              },
              onError: (e) => toast.error(errorText(e)),
            },
          )
        }
      >
        Save
      </Button>
    </SettingsBlock>
  )
}
