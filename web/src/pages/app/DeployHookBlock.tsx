// App settings block: a secret address a host or CI calls after each deploy, which starts quick
// checks (headers, TLS, exposed files), at most 6 an hour. The address is shown once, right after
// it's made; a new one replaces the old.
// Uses: hooks-deploy, CodeBlock (CopyButton), settingsLayout, ui/button, sonner.
// Used by: AppSettingsPage (inside AdminFieldset).
import { useState } from 'react'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useDeployHook, useMakeDeployHook, useRevokeDeployHook } from '@/api/hooks-deploy'
import { CopyButton } from '@/components/CodeBlock'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/utils'
import { SettingsBlock } from './settingsLayout'

export function DeployHookBlock({ app }: { app: App }) {
  const state = useDeployHook(app.id)
  const make = useMakeDeployHook(app.id)
  const revoke = useRevokeDeployHook(app.id)
  const [url, setUrl] = useState('')
  const isSet = Boolean(state.data?.set)
  return (
    <SettingsBlock
      title="Deploy hook"
      hint="Call this address after each deploy and SecFlash runs quick checks at once."
    >
      {url && (
        <div className="mb-3 space-y-2">
          <code
            aria-label="Deploy hook address"
            className="block w-full break-all rounded-sm border border-line bg-raised px-2.5 py-2 font-mono text-xs"
          >
            {url}
          </code>
          <div className="flex items-center gap-2">
            <CopyButton text={url} />
            <span className="text-xs text-muted">Shown once. Keep it secret.</span>
          </div>
        </div>
      )}
      <div className="flex items-center gap-2">
        <Button
          variant="secondary"
          disabled={make.isPending}
          onClick={() =>
            make.mutate(undefined, {
              onSuccess: (r) => setUrl(r.url),
              onError: (e) => toast.error(errorText(e)),
            })
          }
        >
          {isSet ? 'Make a new address' : 'Make an address'}
        </Button>
        {isSet && (
          <Button
            variant="ghost"
            disabled={revoke.isPending}
            onClick={() =>
              revoke.mutate(undefined, {
                onSuccess: () => {
                  setUrl('')
                  toast.success('Deploy hook removed')
                },
                onError: (e) => toast.error(errorText(e)),
              })
            }
          >
            Remove
          </Button>
        )}
      </div>
    </SettingsBlock>
  )
}
