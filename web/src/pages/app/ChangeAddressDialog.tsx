// ChangeAddressDialog: "Change address" in App settings → Name and address (admins only). The
// pop-up says what moves with the app before saving: pages to scan and issues on the old address
// go to the same path on the new one, uptime monitoring follows within a minute, and the custom
// request header (when set) is from now on sent only to the new address, or removed if ticked.
// The API runs the SSRF guard again (app.services.app_address); its refusal shows in the pop-up.
// A repo-only app (no address yet) gets "Add website" instead: it becomes a normal app.
// Uses: hooks-apps (useChangeAddress), AddAppForm (hostOf), ui/dialog, ui/input, ui/button,
// sonner. Used by: AppSettingsBlocks (NameBlock).
import { ArrowRightLeft, Globe } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useChangeAddress } from '@/api/hooks-apps'
import type { App } from '@/api/types'
import { hostOf } from '@/components/AddAppForm'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { errorText } from '@/lib/utils'

/** The origin the custom header would go to, as typed (scheme://host[:port]), or ''. */
export function originOf(url: string): string {
  const raw = url.trim()
  if (!raw) return ''
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`).origin
  } catch {
    return ''
  }
}

export function ChangeAddressButton({ app }: { app: App }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button type="button" variant="secondary" onClick={() => setOpen(true)}>
        {app.url ? (
          <>
            <ArrowRightLeft /> Change address
          </>
        ) : (
          <>
            <Globe /> Add website
          </>
        )}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-lg">
          {open && <ChangeAddressForm app={app} onDone={() => setOpen(false)} />}
        </DialogContent>
      </Dialog>
    </>
  )
}

export function ChangeAddressForm({ app, onDone }: { app: App; onDone: () => void }) {
  const change = useChangeAddress(app.id)
  const [url, setUrl] = useState('')
  const [removeHeader, setRemoveHeader] = useState(false)
  const [error, setError] = useState('')
  const origin = originOf(url)
  const headerSet = app.custom_header_set && app.custom_header_name
  const adding = !app.url // a repo-only app gets its first address

  function submit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    change.mutate(
      { url: url.trim(), remove_custom_header: removeHeader },
      {
        onSuccess: (out) => {
          const parts = [
            adding
              ? `${app.name} now has a website: ${out.app.url}.`
              : `${app.name} now lives at ${out.app.url}.`,
          ]
          if (out.issues_moved) parts.push(`${out.issues_moved} issues moved with it.`)
          if (out.pages_dropped?.length) parts.push(`${out.pages_dropped.length} pages dropped.`)
          toast.success(parts.join(' '))
          onDone()
        },
        onError: (err) => setError(errorText(err, 'Could not change the address')),
      },
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      {adding ? (
        <DialogTitle>Add a website to {app.name}</DialogTitle>
      ) : (
        <div>
          <DialogTitle>Change the address of {app.name}</DialogTitle>
          <DialogDescription>
            For the same site at a new address, like a new domain. To check another site, add it as
            a new app or duplicate this one.
          </DialogDescription>
        </div>
      )}
      <div className="space-y-1.5">
        <Label htmlFor="move-url">{adding ? 'Address' : 'New address'}</Label>
        <Input
          id="move-url"
          className="font-mono"
          placeholder="https://www.example.com"
          required
          autoFocus
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        {!adding && (
          <p className="text-xs text-muted">
            Now <span className="font-mono">{app.url}</span>. The new address is checked like a new
            app: public addresses only.
          </p>
        )}
      </div>
      {!adding && (
        <ul className="list-disc space-y-1 pl-5 text-sm">
          <li>Pages to scan and issues move to the same path on the new address.</li>
          <li>Uptime monitoring checks the new address within a minute; its history runs on.</li>
          <li>The first report at the new address won't alert a score drop against the old one.</li>
        </ul>
      )}
      {headerSet && (
        <div className="space-y-2 rounded-md border border-line p-3">
          <p className="text-sm">
            The custom request header <span className="font-mono">{app.custom_header_name}</span>{' '}
            will be sent only to{' '}
            <span className="font-mono">{origin || hostOf(url) || 'the new address'}</span> from now
            on, never to the old one.
          </p>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              className="size-4 accent-brand"
              checked={removeHeader}
              onChange={(e) => setRemoveHeader(e.target.checked)}
            />
            Remove the header instead
          </label>
        </div>
      )}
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
        <Button type="submit" disabled={change.isPending || !url.trim()}>
          {adding ? 'Add website' : 'Change address'}
        </Button>
      </div>
    </form>
  )
}
