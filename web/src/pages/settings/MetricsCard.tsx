// MetricsCard (Settings → Advanced, admins only): the token for the metrics endpoint Prometheus
// reads. Off until a token is made; the token is shown once, here, with the address to scrape. A
// new token replaces the old one, and Revoke (after a confirm) turns the endpoint off.
// Uses: hooks-metrics, Ago, CodeBlock, ConfirmDialog, skeletons, ui/*, react-router.
// Used by: AdvancedTab.
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useCreateMetricsToken, useMetrics, useRevokeMetricsToken } from '@/api/hooks-metrics'
import { Ago } from '@/components/Ago'
import { CodeBlock } from '@/components/CodeBlock'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'

export function MetricsCard() {
  const metrics = useMetrics()
  const create = useCreateMetricsToken()
  const revoke = useRevokeMetricsToken()
  const [token, setToken] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)
  if (metrics.isLoading) return <CardSkeleton lines={2} />
  if (!metrics.data)
    return (
      <p className="text-sm text-muted">{errorText(metrics.error, 'Could not load the setting')}</p>
    )
  const { enabled, prefix, created_at, url } = metrics.data
  const make = () =>
    create.mutate(undefined, {
      onSuccess: (made) => setToken(made.token),
      onError: (e) => toast.error(errorText(e)),
    })
  return (
    <Card>
      <CardHeader>
        <CardTitle>Metrics endpoint</CardTitle>
        <span className={enabled ? 'text-sm text-ok' : 'text-sm text-muted'}>
          {enabled ? 'On' : 'Off'}
        </span>
      </CardHeader>
      <CardBody className="space-y-4">
        {enabled && (
          <p className="text-sm">
            Token <span className="font-mono">{prefix}…</span>
            {created_at && <Ago iso={created_at} prefix=", made " />}
          </p>
        )}
        {token && (
          <div className="space-y-2">
            <p className="text-sm font-medium">Copy the token now: it is never shown again.</p>
            <CodeBlock text={token} />
          </div>
        )}
        {enabled && (
          <div className="space-y-2">
            <p className="text-sm font-medium">Address for Prometheus</p>
            <CodeBlock text={url} />
          </div>
        )}
        <div className="flex items-center gap-2">
          <Button
            variant={enabled ? 'secondary' : 'default'}
            disabled={create.isPending}
            onClick={make}
          >
            {enabled ? 'Make a new token' : 'Make a token'}
          </Button>
          {enabled && (
            <Button variant="secondary" onClick={() => setConfirming(true)}>
              Revoke
            </Button>
          )}
          <Link to="/docs/metrics" className="ml-2 text-sm underline underline-offset-2">
            How to scrape it
          </Link>
        </div>
      </CardBody>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="Revoke the metrics token?"
        description="Prometheus loses access at once and the endpoint turns off. To turn it on again, make a new token. This cannot be undone."
        confirm="Revoke token"
        pending={revoke.isPending}
        onConfirm={() =>
          revoke.mutate(undefined, {
            onSuccess: () => {
              setToken(null)
              setConfirming(false)
              toast.success('Metrics token revoked')
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </Card>
  )
}
