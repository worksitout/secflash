// DuplicateAppDialog: "Duplicate" on an app opens the Add app pop-up filled in from it: a new
// address (required, empty), the name "<name> (copy)" and the same project. Saving makes a new app
// with the same settings (pages moved to the new address, scope, repo, test login, schedule, load
// test defaults, alert channel rules) and none of the data (issues, reports, uptime history, SBOMs).
// A member's copy takes only the settings a member may change; the pop-up says so before saving
// and the toast names what was left out.
// Uses: hooks-apps (useDuplicateApp), hooks-projects, AdminOnly (useIsAdmin), ui/dialog, ui/input,
// ui/button, AddAppForm (hostOf), sonner. Used by: AppAccordion (the ⋯ menu), App settings (General).
import { Copy } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useDuplicateApp } from '@/api/hooks-apps'
import { useProjects } from '@/api/hooks-projects'
import type { App } from '@/api/types'
import { hostOf } from '@/components/AddAppForm'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { errorText } from '@/lib/utils'

/** What a member's copy leaves out, in one line (the API names the same blocks). */
export const MEMBER_COPY_NOTE =
  'As a member, your copy takes the name, project and DKIM selectors. Pages, scope, repo, test login, custom header, schedule, API files, load test defaults, preview patterns and alert rules are copied only when an admin duplicates.'

export function DuplicateAppButton({
  app,
  variant = 'secondary',
}: {
  app: App
  variant?: 'secondary' | 'ghost'
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant={variant} onClick={() => setOpen(true)}>
        <Copy /> Duplicate
      </Button>
      <DuplicateAppDialog app={app} open={open} onOpenChange={setOpen} />
    </>
  )
}

/** The pop-up alone, for a menu item to open. */
export function DuplicateAppDialog({
  app,
  open,
  onOpenChange,
}: {
  app: App
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        {open && <DuplicateForm app={app} onDone={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  )
}

export function DuplicateForm({ app, onDone }: { app: App; onDone: () => void }) {
  const admin = useIsAdmin()
  const projects = useProjects()
  const duplicate = useDuplicateApp(app.id)
  const navigate = useNavigate()
  const [url, setUrl] = useState('')
  const [name, setName] = useState(`${app.name} (copy)`)
  const [projectId, setProjectId] = useState(app.project_id)
  const [error, setError] = useState('')
  const list = projects.data ?? []

  function submit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    duplicate.mutate(
      { url: url.trim(), name: name.trim(), project_id: projectId },
      {
        onSuccess: (made) => {
          if (made.not_copied?.length) {
            toast.success(
              `${made.name} added. Not copied (admins only): ${made.not_copied.join(', ')}.`,
            )
          } else {
            toast.success(`${made.name} added with the settings of ${app.name}.`)
          }
          onDone()
          void navigate(`/apps/${made.id}/overview`)
        },
        onError: (err) => setError(errorText(err, 'Could not duplicate this app')),
      },
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <DialogTitle>Duplicate {app.name}</DialogTitle>
        <DialogDescription>
          A new app with the same settings at another address. Issues, reports, uptime history and
          SBOMs stay with {app.name}.
        </DialogDescription>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="dup-url">Address</Label>
        <Input
          id="dup-url"
          className="font-mono"
          placeholder="https://staging.example.com"
          required
          autoFocus
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="dup-name">Name</Label>
        <Input
          id="dup-name"
          maxLength={255}
          placeholder={hostOf(url) || 'Name'}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      {list.length > 1 && (
        <div className="space-y-1.5">
          <Label htmlFor="dup-project">Project</Label>
          <Select id="dup-project" value={projectId} onValueChange={(v) => setProjectId(Number(v))}>
            {list.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
        </div>
      )}
      {!admin && <p className="text-xs text-muted">{MEMBER_COPY_NOTE}</p>}
      {error && (
        <p role="alert" className="text-sm text-critical">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <DialogClose asChild>
          <Button type="button" variant="ghost">
            Cancel
          </Button>
        </DialogClose>
        <Button type="submit" disabled={duplicate.isPending || !url.trim()}>
          <Copy /> Duplicate
        </Button>
      </div>
    </form>
  )
}
