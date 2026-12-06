// ProviderCode (/login?provider=code): after the sign-in provider said yes, the second step, the
// 6-digit code from the authenticator app (or a recovery code), just like the password login asks
// it. Two-factor is never skipped. Then it goes to `next` (only a page on this site, e.g. the MCP
// consent page) or Home. An expired half-login (10 minutes) says so and offers the login again.
// Uses: api client, hooks-oidc, RequireAuth.returnPath, AuthLayout, ui/*. Used by: LoginPage.
import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api, ApiError, call } from '@/api/client'
import { useProviderPublic } from '@/api/hooks-oidc'
import { returnPath } from '@/components/RequireAuth'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { errorText } from '@/lib/utils'
import { AuthLayout } from './AuthLayout'

function message(e: unknown) {
  if (e instanceof ApiError && e.status === 429) return 'Too many tries, wait 15 minutes'
  if (e instanceof ApiError && e.detail === 'not logged in')
    return 'This sign-in has expired. Start again from the login page.'
  return errorText(e)
}

export function ProviderCode({ next }: { next: string }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const provider = useProviderPublic()
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const name = provider.data?.name || 'your provider'

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      await call(api.POST('/api/auth/two-factor', { body: { code: code.trim() } }))
      await qc.invalidateQueries({ queryKey: ['me'] })
      navigate(returnPath({ from: next }), { replace: true })
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthLayout
      title="Log in"
      intro={`Signed in with ${name}. Now the 6-digit code from your authenticator app.`}
    >
      <form onSubmit={submit} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="provider-code">Authenticator code</Label>
          <Input
            id="provider-code"
            autoComplete="one-time-code"
            className="font-mono"
            required
            autoFocus
            placeholder="6-digit code, or a recovery code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </div>
        {error && (
          <p role="alert" className="text-sm text-critical">
            {error}
          </p>
        )}
        <Button type="submit" disabled={busy || !code.trim()}>
          Log in
        </Button>
        <Link
          to="/login"
          replace
          className="block text-xs text-muted underline underline-offset-2 hover:text-fg"
        >
          Log in with your password instead
        </Link>
      </form>
    </AuthLayout>
  )
}
