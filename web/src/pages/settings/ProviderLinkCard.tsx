// ProviderLinkCard (Settings → Account): link your account to the sign-in provider the admin set
// up (Users → Sign in with your provider), or unlink it. Linking goes through the provider once
// while you are logged in; afterwards its button on the login page signs you in, and the
// authenticator code is still asked. Shows nothing when no provider is set up. Reads the
// ?provider=linked / ?provider_error= the provider's trip comes back with, says it, and clears it.
// Uses: hooks-oidc, Ago, ConfirmDialog, ui/*, lib/utils. Used by: AccountTab.
import { Link2, Unlink } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { toast } from 'sonner'
import {
  providerErrorText,
  startProviderLink,
  useMyProviderLink,
  useUnlinkProvider,
} from '@/api/hooks-oidc'
import { Ago } from '@/components/Ago'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { dateOnly, errorText } from '@/lib/utils'

export function ProviderLinkCard() {
  const link = useMyProviderLink()
  const unlink = useUnlinkProvider()
  const [params, setParams] = useSearchParams()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const back = params.get('provider')
  const backError = params.get('provider_error')
  const name = link.data?.name || 'your provider'

  const loaded = link.data !== undefined
  useEffect(() => {
    if ((!back && !backError) || !loaded) return
    if (back === 'linked') toast.success(`${name} linked`)
    if (backError) setError(providerErrorText(backError, name))
    setParams({}, { replace: true })
  }, [back, backError, loaded, name, setParams])

  if (!link.data?.enabled) return null
  const d = link.data

  async function start() {
    setError('')
    setBusy(true)
    try {
      await startProviderLink()
    } catch (e) {
      setError(errorText(e))
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Sign in with {d.name}</CardTitle>
      </CardHeader>
      <CardBody className="space-y-4">
        {d.linked ? (
          <>
            <p className="max-w-lg text-sm text-muted">
              Linked {d.linked_at ? `on ${dateOnly(d.linked_at)}` : ''}
              {d.last_used_at ? (
                <>
                  , <Ago iso={d.last_used_at} prefix="last used " />
                </>
              ) : (
                ', not used yet'
              )}
              . The {d.name} button on the login page signs you in; your authenticator code is still
              asked.
            </p>
            <Button variant="secondary" onClick={() => setConfirming(true)}>
              <Unlink /> Unlink {d.name}
            </Button>
          </>
        ) : (
          <>
            <p className="max-w-lg text-sm text-muted">
              Link your {d.name} account to log in with it instead of your password. You go to{' '}
              {d.name} once to confirm. Your authenticator code is still asked at every login.
            </p>
            <Button variant="secondary" disabled={busy} onClick={() => void start()}>
              <Link2 /> Link {d.name}
            </Button>
          </>
        )}
        {error && (
          <p role="alert" className="text-sm text-critical">
            {error}
          </p>
        )}
      </CardBody>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={`Unlink ${d.name}?`}
        description={`The ${d.name} button stops logging you in. Your password and authenticator keep working; you can link it again later.`}
        confirm="Unlink"
        pending={unlink.isPending}
        onConfirm={() =>
          unlink.mutate(undefined, {
            onSuccess: () => {
              toast.success(`${d.name} unlinked`)
              setConfirming(false)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </Card>
  )
}
