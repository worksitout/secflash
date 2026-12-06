// App settings → Previews: the preview addresses an admin approves in advance (host patterns, one
// per line, and how many days a new preview lives; admins only, never over MCP), this app's
// previews with their expiry and Keep 7 more days, and New preview (an address and, if wanted,
// days). A member may make a preview only at an address matching a pattern; the API decides.
// On a preview itself the section says whose preview it is and when it expires instead.
// Uses: hooks (useApps, useUpdateApp), hooks-apps (useCreatePreview), KeepPreviewButton,
// lib/previews, lib/unsaved, StatusBadge, settingsLayout, ui/*. Used by: AppSettingsPage.
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useApps, useUpdateApp } from '@/api/hooks'
import { useCreatePreview } from '@/api/hooks-apps'
import type { App } from '@/api/types'
import { KeepPreviewButton as KeepButton } from '@/components/KeepPreviewButton'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { Input, Label, Textarea } from '@/components/ui/input'
import { expiresIn, patternList, previewTag } from '@/lib/previews'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

export function PreviewPatternsBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const saved = (app.preview_patterns ?? []).join('\n')
  const [text, setText] = useState(saved)
  const [days, setDays] = useState(app.preview_days ?? 7)
  const [error, setError] = useState('')
  const dirty = text !== saved || days !== (app.preview_days ?? 7)
  useUnsaved('Preview patterns', dirty)

  function save() {
    setError('')
    update.mutate(
      { preview_patterns: patternList(text), preview_days: days },
      {
        onSuccess: (a) => {
          setText((a.preview_patterns ?? []).join('\n'))
          toast.success('Preview patterns saved')
        },
        onError: (e) => setError(errorText(e)),
      },
    )
  }

  return (
    <SettingsBlock
      id="preview-patterns"
      title="Preview patterns"
      hint="Preview addresses you approve in advance: a preview at a matching host starts at once, also from CI or your AI assistant."
      more={
        <>
          <p>
            One host per line. * stands for one or more letters, digits or dashes inside one part of
            the name and never crosses a dot, so myapp-*.vercel.app matches
            myapp-git-main-team.vercel.app but not other people’s Vercel projects. *.vercel.app on
            its own is refused for that reason.
          </p>
          <p>
            A preview made over MCP at any other address waits as pending until you approve it in
            Apps. Patterns are set here only, never over MCP, and a matching address still passes
            the target guard.
          </p>
        </>
      }
    >
      <div className="grid grid-cols-[minmax(0,1fr)_10rem] gap-4">
        <div>
          <Label htmlFor="preview-patterns-box" className="mb-1.5">
            Patterns
          </Label>
          <Textarea
            id="preview-patterns-box"
            rows={4}
            className="font-mono"
            placeholder={'myapp-*.vercel.app\npr-*.staging.example.com'}
            value={text}
            aria-invalid={error ? true : undefined}
            onChange={(e) => setText(e.target.value)}
          />
        </div>
        <Field label="A preview lives" htmlFor="preview-days" hint="1 to 30 days">
          <Input
            id="preview-days"
            type="number"
            min={1}
            max={30}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          />
        </Field>
      </div>
      {error && (
        <p role="alert" className="text-xs text-critical">
          {error}
        </p>
      )}
      <Button disabled={update.isPending || !dirty || days < 1 || days > 30} onClick={save}>
        Save
      </Button>
    </SettingsBlock>
  )
}

export function PreviewListBlock({ app }: { app: App }) {
  const apps = useApps()
  const create = useCreatePreview(app.id)
  const [url, setUrl] = useState('')
  const [days, setDays] = useState('')
  const [error, setError] = useState('')
  const previews = (apps.data ?? []).filter((a) => a.parent_id === app.id)
  const patterns = app.preview_patterns ?? []

  function submit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    create.mutate(
      { url: url.trim(), days: days ? Number(days) : null },
      {
        onSuccess: (p) => {
          setUrl('')
          setDays('')
          toast.success(`Preview ${p.name} ready (${expiresIn(p.expires_at)}).`)
        },
        onError: (err) => setError(errorText(err, 'Could not make this preview')),
      },
    )
  }

  return (
    <SettingsBlock
      id="previews"
      title="Previews of this app"
      hint="Short-lived copies at a staging or pull request preview address, with this app's settings."
      more={
        <>
          <p>
            A preview copies this app’s settings (pages moved to its address) but never the
            schedule, and gets no uptime monitor. Its alerts are off unless a channel rule picks it.
            Its report compares its issues with this app’s.
          </p>
          <p>
            The daily cleanup deletes a preview when it expires, with its issues and reports. A
            member can make a preview only at an address matching a pattern.
          </p>
        </>
      }
    >
      {previews.length > 0 && (
        <ul className="divide-y divide-line rounded-md border border-line">
          {previews.map((p) => (
            <li key={p.id} className="flex items-center gap-3 px-3 py-2">
              <Link
                to={`/apps/${p.id}/overview`}
                className="min-w-0 flex-1 truncate font-mono text-xs"
              >
                {p.url}
              </Link>
              {p.status === 'pending' && <StatusBadge status="pending" />}
              <span className="shrink-0 text-xs text-muted">{previewTag(p)}</span>
              <KeepButton app={p} />
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={submit} className="flex items-end gap-2">
        <div className="min-w-0 flex-1 space-y-1.5">
          <Label htmlFor="preview-url">New preview address</Label>
          <Input
            id="preview-url"
            className="font-mono"
            required
            placeholder={
              patterns[0] ? `https://${patterns[0].replace('*', 'pr-12')}` : 'https://...'
            }
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </div>
        <div className="w-28 space-y-1.5">
          <Label htmlFor="preview-new-days">Days</Label>
          <Input
            id="preview-new-days"
            type="number"
            min={1}
            max={30}
            placeholder={String(app.preview_days ?? 7)}
            value={days}
            onChange={(e) => setDays(e.target.value)}
          />
        </div>
        <Button type="submit" disabled={create.isPending || !url.trim()}>
          <Plus /> New preview
        </Button>
      </form>
      {error && (
        <p role="alert" className="text-xs text-critical">
          {error}
        </p>
      )}
    </SettingsBlock>
  )
}

/** On a preview's own settings: whose preview it is and when it goes. */
export function PreviewOfBlock({ app }: { app: App }) {
  const apps = useApps()
  const parent = (apps.data ?? []).find((a) => a.id === app.parent_id)
  return (
    <SettingsBlock
      title="This is a preview"
      hint="The daily cleanup deletes it with its issues and reports when it expires."
    >
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm">
          Preview of{' '}
          {parent ? <Link to={`/apps/${parent.id}/overview`}>{parent.name}</Link> : 'its app'} ·{' '}
          {expiresIn(app.expires_at)}
        </p>
        <KeepButton app={app} />
      </div>
    </SettingsBlock>
  )
}
