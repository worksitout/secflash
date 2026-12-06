// ProviderLoginCard (Settings → Users, admins only): Sign in with your provider (OpenID Connect,
// your own keys). The issuer URL, client ID, client secret (write-only: "Set" or not) and the
// button label; the redirect URL to paste at the provider; Test reads the discovery document and
// says what it found. With issuer, client ID and secret all saved the button shows on the login
// page; without them nothing changes. Links to the setup steps per provider in the docs.
// UserProviderLink is a Users row's "Provider linked" with the admin's Unlink.
// Uses: hooks-oidc, SecretField, CopyButton, ConfirmDialog, CardSkeleton, ui/*, lib/utils.
// Used by: UsersTab.
import { CircleCheck, CircleX, Loader2, PlugZap, Unlink } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import {
  type ProviderLink,
  type ProviderSettings,
  type ProviderSettingsIn,
  type ProviderTest,
  useProviderSettings,
  useRemoveProviderLink,
  useSaveProviderSettings,
  useTestProvider,
} from '@/api/hooks-oidc'
import { CopyButton } from '@/components/CodeBlock'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { SecretField } from '@/components/SecretField'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/input'
import { errorText } from '@/lib/utils'

export function ProviderLoginCard() {
  const settings = useProviderSettings()
  if (settings.isLoading) return <CardSkeleton lines={4} />
  if (!settings.data)
    return (
      <p className="text-sm text-muted">
        {errorText(settings.error, 'Could not load the sign-in provider')}
      </p>
    )
  return <ProviderForm saved={settings.data} />
}

function ProviderForm({ saved }: { saved: ProviderSettings }) {
  const save = useSaveProviderSettings()
  const [issuer, setIssuer] = useState(saved.issuer)
  const [clientId, setClientId] = useState(saved.client_id)
  const [label, setLabel] = useState(saved.label)
  useEffect(() => {
    setIssuer(saved.issuer)
    setClientId(saved.client_id)
    setLabel(saved.label)
  }, [saved.issuer, saved.client_id, saved.label])
  const dirty = issuer !== saved.issuer || clientId !== saved.client_id || label !== saved.label

  async function put(extra: Partial<ProviderSettingsIn>, done: string): Promise<boolean> {
    try {
      await save.mutateAsync({ issuer, client_id: clientId, label, ...extra })
      toast.success(done)
      return true
    } catch (e) {
      toast.error(errorText(e))
      return false
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Sign in with your provider</CardTitle>
        <span className={saved.enabled ? 'text-sm text-ok' : 'text-sm text-muted'}>
          {saved.enabled ? 'On' : 'Off'}
        </span>
      </CardHeader>
      <CardBody className="space-y-5">
        <p className="max-w-2xl text-sm text-muted">
          Lets people sign in with Google, Microsoft, Authentik, Keycloak, GitLab or Zitadel (OpenID
          Connect) instead of their password. Only people who already have an account and linked it
          in Account can use it; their authenticator code is still asked. Setup per provider:{' '}
          <Link to="/docs/sign-in-provider" className="underline underline-offset-2">
            Sign in with your provider
          </Link>
          .
        </p>
        <div className="space-y-1.5">
          <Label htmlFor="oidc-redirect">Redirect URL to paste at the provider</Label>
          <div className="flex items-center gap-2">
            <code
              id="oidc-redirect"
              className="min-w-0 flex-1 truncate rounded-md border border-line bg-raised px-3 py-2 font-mono text-[0.8125rem]"
            >
              {saved.redirect_uri}
            </code>
            <CopyButton text={saved.redirect_uri} />
          </div>
        </div>
        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="oidc-issuer">Issuer URL</Label>
            <Input
              id="oidc-issuer"
              className="font-mono"
              spellCheck={false}
              placeholder="https://accounts.google.com"
              value={issuer}
              onChange={(e) => setIssuer(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="oidc-client">Client ID</Label>
            <Input
              id="oidc-client"
              className="font-mono"
              spellCheck={false}
              autoComplete="off"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="oidc-label">Button label</Label>
            <Input
              id="oidc-label"
              maxLength={60}
              placeholder={saved.default_label}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
        </div>
        {saved.warning && <p className="text-sm text-medium">{saved.warning}</p>}
        <Button disabled={save.isPending || !dirty} onClick={() => void put({}, 'Provider saved')}>
          Save
        </Button>
        <SecretField
          id="oidc-secret"
          label="Client secret"
          isSet={saved.client_secret_set}
          busy={save.isPending}
          help="Stored encrypted. It is never shown again after you save it."
          onSave={(v) => put({ client_secret: v }, 'Client secret saved')}
          onClear={() => void put({ client_secret: '' }, 'Client secret removed')}
        />
        <TestPanel ready={Boolean(saved.issuer)} />
      </CardBody>
    </Card>
  )
}

function TestPanel({ ready }: { ready: boolean }) {
  const test = useTestProvider()
  const [result, setResult] = useState<ProviderTest | null>(null)
  const [failed, setFailed] = useState('')

  async function run() {
    setResult(null)
    setFailed('')
    try {
      setResult(await test.mutateAsync())
    } catch (e) {
      setFailed(errorText(e))
    }
  }

  const lines = result
    ? [
        { ok: result.ok, text: result.message },
        ...result.checks.map((c) => ({ ok: c.ok, text: `${c.name}: ${c.message}` })),
      ]
    : failed
      ? [{ ok: false, text: failed }]
      : []

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <Button variant="secondary" disabled={!ready || test.isPending} onClick={() => void run()}>
          {test.isPending ? <Loader2 className="animate-spin" /> : <PlugZap />}
          {test.isPending ? 'Testing...' : 'Test'}
        </Button>
        {!ready && (
          <span className="text-sm text-muted">Save the issuer URL first, then test.</span>
        )}
        {ready && (
          <span className="text-sm text-muted">
            Reads the provider’s discovery document and signing keys.
          </span>
        )}
      </div>
      {lines.length > 0 && (
        <ul aria-live="polite" className="space-y-1.5 text-sm">
          {lines.map((l, i) => (
            <li key={i} className="flex items-start gap-2">
              {l.ok ? (
                <CircleCheck className="mt-0.5 size-4 shrink-0 text-ok" aria-label="Works" />
              ) : (
                <CircleX className="mt-0.5 size-4 shrink-0 text-critical" aria-label="Problem" />
              )}
              <span className="min-w-0 break-all">{l.text}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** In a Users row: this person's provider link, and an admin's Unlink (asks first). */
export function UserProviderLink({ email, link }: { email: string; link: ProviderLink }) {
  const remove = useRemoveProviderLink()
  const [confirming, setConfirming] = useState(false)
  return (
    <>
      <Button
        variant="ghost"
        size="sm"
        aria-label={`Unlink the provider account of ${email}`}
        title={link.current ? 'Signs in with the provider' : 'Linked to an earlier issuer'}
        onClick={() => setConfirming(true)}
      >
        <Unlink /> {link.current ? 'Provider linked' : 'Old provider link'}
      </Button>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={`Unlink ${email}'s provider account?`}
        description="The provider button stops signing them in. Their password and authenticator keep working, and they can link it again from Account."
        confirm="Unlink"
        pending={remove.isPending}
        onConfirm={() =>
          remove.mutate(link.user_id, {
            onSuccess: () => {
              toast.success(`${email}: provider unlinked`)
              setConfirming(false)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
    </>
  )
}
