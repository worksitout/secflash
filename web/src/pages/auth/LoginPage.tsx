// LoginPage (/login): one screen — email, password (with a show/hide eye) and the authenticator
// code together — plus a "Forgot password?" path (beside the password label) that sets a new
// password with a saved recovery code. Two-factor stays required. After login it returns to the page that sent you here. A 429 shows the 15-minute wait message.
// With Sign in with your provider set up, its button sits under the form; the provider sends the
// browser back to /login?provider=code (then only the authenticator code is asked, ProviderCode)
// or /login?provider_error=... (said in words).
// Uses: react-hook-form, api client, react-query, hooks-oidc, PasswordInput, ProviderCode.
// Used by: src/App.tsx routes.
import { useQueryClient } from '@tanstack/react-query'
import { type ReactNode, useState } from 'react'
import { useForm } from 'react-hook-form'
import { Navigate, useLocation, useNavigate, useSearchParams } from 'react-router'
import { api, ApiError, call } from '@/api/client'
import { useSetupState } from '@/api/hooks'
import { providerErrorText, startProviderLogin, useProviderPublic } from '@/api/hooks-oidc'
import { returnPath } from '@/components/RequireAuth'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { PasswordInput } from '@/components/ui/password-input'
import { errorText } from '@/lib/utils'
import { AuthLayout, FormError } from './AuthLayout'
import { ProviderCode } from './ProviderCode'

function message(e: unknown) {
  if (e instanceof ApiError && e.status === 429) return 'Too many tries, wait 15 minutes'
  return errorText(e)
}

export default function LoginPage() {
  const setup = useSetupState()
  const [params] = useSearchParams()
  if (setup.data?.needs_setup) return <Navigate to="/setup" replace />
  if (params.get('provider') === 'code') return <ProviderCode next={params.get('next') ?? ''} />
  return <Forms />
}

function Forms() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const location = useLocation()
  const [params] = useSearchParams()
  const provider = useProviderPublic()
  const [mode, setMode] = useState<'login' | 'reset'>('login')
  // Why the provider's sign-in came back without a login, until the next try.
  const [providerError, setProviderError] = useState(params.get('provider_error'))
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const login = useForm<{ email: string; password: string; code: string }>()
  const reset = useForm<{ email: string; recovery_code: string; new_password: string }>()

  async function run(fn: () => Promise<void>) {
    setError('')
    setProviderError(null)
    setBusy(true)
    try {
      await fn()
    } catch (e) {
      setError(message(e))
    } finally {
      setBusy(false)
    }
  }

  const onLogin = login.handleSubmit((v) =>
    run(async () => {
      await call(api.POST('/api/auth/login', { body: { email: v.email, password: v.password } }))
      await call(api.POST('/api/auth/two-factor', { body: { code: v.code.trim() } }))
      await qc.invalidateQueries({ queryKey: ['me'] })
      navigate(returnPath(location.state), { replace: true })
    }),
  )

  const onReset = reset.handleSubmit((v) =>
    run(async () => {
      await call(
        api.POST('/api/auth/reset-password', {
          body: {
            email: v.email,
            recovery_code: v.recovery_code.trim(),
            new_password: v.new_password,
          },
        }),
      )
      login.setValue('email', v.email)
      setNotice('Password changed. Log in with your new password and your authenticator.')
      setMode('login')
    }),
  )

  if (mode === 'reset') {
    return (
      <AuthLayout
        title="Reset password"
        intro="Use one of the recovery codes you saved when you set up two-factor."
      >
        <form onSubmit={onReset} className="space-y-4">
          <Field label="Email" htmlFor="r-email">
            <Input
              id="r-email"
              type="email"
              autoComplete="username"
              autoFocus
              required
              {...reset.register('email')}
            />
          </Field>
          <Field label="Recovery code" htmlFor="r-code">
            <Input
              id="r-code"
              className="font-mono"
              autoComplete="off"
              required
              {...reset.register('recovery_code')}
            />
          </Field>
          <Field label="New password" htmlFor="r-pass">
            <PasswordInput
              id="r-pass"
              autoComplete="new-password"
              required
              minLength={12}
              {...reset.register('new_password')}
            />
          </Field>
          <p className="text-xs text-muted">At least 12 characters.</p>
          {error && <FormError>{error}</FormError>}
          <Button type="submit" disabled={busy} className="w-full">
            {busy ? 'Resetting…' : 'Reset password'}
          </Button>
          <button
            type="button"
            onClick={() => {
              setError('')
              setMode('login')
            }}
            className="mx-auto block text-sm text-muted underline underline-offset-2 hover:text-fg"
          >
            Back to login
          </button>
        </form>
      </AuthLayout>
    )
  }

  return (
    <AuthLayout title="Log in">
      <form onSubmit={onLogin} className="space-y-4">
        <Field label="Email" htmlFor="email">
          <Input
            id="email"
            type="email"
            autoComplete="username"
            autoFocus
            required
            {...login.register('email')}
          />
        </Field>
        <Field
          label="Password"
          htmlFor="password"
          aside={
            <button
              type="button"
              onClick={() => {
                setError('')
                setNotice('')
                setMode('reset')
              }}
              className="text-xs text-muted underline underline-offset-2 hover:text-fg"
            >
              Forgot password?
            </button>
          }
        >
          <PasswordInput
            id="password"
            autoComplete="current-password"
            required
            {...login.register('password')}
          />
        </Field>
        <Field label="Authenticator code" htmlFor="code">
          <Input
            id="code"
            autoComplete="one-time-code"
            className="font-mono"
            required
            placeholder="6-digit code, or a recovery code"
            {...login.register('code')}
          />
        </Field>
        {notice && <p className="text-sm text-ok">{notice}</p>}
        {error && <FormError>{error}</FormError>}
        {providerError && !error && (
          <FormError>{providerErrorText(providerError, provider.data?.name ?? '')}</FormError>
        )}
        <Button type="submit" disabled={busy} className="w-full">
          {busy ? 'Logging in…' : 'Log in'}
        </Button>
      </form>
      {provider.data?.enabled && (
        <div className="mt-5 space-y-3 border-t border-line pt-5">
          <Button
            type="button"
            variant="secondary"
            className="w-full"
            disabled={busy}
            onClick={() => run(() => startProviderLogin(returnPath(location.state)))}
          >
            {provider.data.label}
          </Button>
          <p className="text-xs text-muted">
            Only for accounts linked in Account. Your authenticator code is still asked.
          </p>
        </div>
      )}
    </AuthLayout>
  )
}

/** A label and its field; `aside` sits at the label's right end (the "Forgot password?" link). */
function Field({
  label,
  htmlFor,
  aside,
  children,
}: {
  label: string
  htmlFor: string
  aside?: ReactNode
  children: ReactNode
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between gap-3">
        <Label htmlFor={htmlFor}>{label}</Label>
        {aside}
      </div>
      {children}
    </div>
  )
}
