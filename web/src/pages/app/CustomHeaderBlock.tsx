// App settings → Custom request header (admins only): a header name and a secret value the checks
// send with every request to this app's own address, for example Vercel's Protection Bypass for
// Automation on a protected preview. The value is write-only (shown as set or not set, never sent
// back by the API), stored encrypted, copied to the app's previews and duplicates, and never sent
// to another host or after a redirect away. PageSpeed loads the page from Google's side and can't
// send it.
// Uses: hooks (useUpdateApp), SecretField, settingsLayout, lib/unsaved, ui/*. Used by:
// AppSettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import { useUpdateApp } from '@/api/hooks'
import type { App } from '@/api/types'
import { SecretField } from '@/components/SecretField'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

export const PAGESPEED_NOTE =
  'Speed tests can’t send it: PageSpeed Insights loads the page from Google’s servers, so a protected preview shows its login page there.'

export function CustomHeaderBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const saved = app.custom_header_name ?? ''
  const [name, setName] = useState(saved)
  const [error, setError] = useState('')
  const dirty = name.trim() !== saved
  useUnsaved('Custom request header', dirty)

  async function put(body: { custom_header_name?: string; custom_header_value?: string }) {
    setError('')
    try {
      const a = await update.mutateAsync(body)
      toast.success(a.custom_header_set ? 'Custom header saved' : 'Custom header removed')
      setName(a.custom_header_name ?? '')
      return true
    } catch (e) {
      setError(errorText(e))
      return false
    }
  }

  return (
    <SettingsBlock
      id="custom-header"
      title="Custom request header"
      hint="Sent with every check's request to this app's own address, for example a host's bypass token for protected previews."
      more={
        <>
          <p>
            For Vercel’s Protection Bypass for Automation, the name is x-vercel-protection-bypass
            and the value is the secret from the project’s Deployment Protection settings.
          </p>
          <p>
            The headers check, the page visit, exposed files and Nuclei, ZAP, the load test and the
            RE checks send it, only to this app’s own address (and a preview’s to its own), never to
            another site or after a redirect away. {PAGESPEED_NOTE}
          </p>
          <p>
            The value is stored encrypted, never shown again and never logged; previews and
            duplicates of this app get it too. Host, Cookie, Authorization, Content-Length and Sec-
            or Proxy- headers can’t be set.
          </p>
        </>
      }
    >
      <div className="grid grid-cols-2 items-end gap-4">
        <Field label="Header name" htmlFor="ch-name">
          <Input
            id="ch-name"
            className="font-mono"
            placeholder="x-vercel-protection-bypass"
            maxLength={128}
            value={name}
            aria-invalid={error ? true : undefined}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>
        <div>
          <Button
            variant="secondary"
            disabled={update.isPending || !dirty || !name.trim() || !app.custom_header_set}
            onClick={() => void put({ custom_header_name: name.trim() })}
          >
            Rename
          </Button>
        </div>
      </div>
      <SecretField
        id="ch-value"
        label="Value"
        help={app.custom_header_set ? undefined : 'Give the name above, then the value.'}
        isSet={app.custom_header_set ?? false}
        busy={update.isPending}
        onSave={(v) => put({ custom_header_name: name.trim(), custom_header_value: v })}
        onClear={() => void put({ custom_header_name: '' })}
      />
      {error && (
        <p role="alert" className="text-xs text-critical">
          {error}
        </p>
      )}
    </SettingsBlock>
  )
}
