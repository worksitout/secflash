// EnrolForm: email + password, then the two-factor QR code and code check, then recovery codes,
// with a quiet "Step n of 3" line over each. Shared by first-run setup and invite pages; the page
// decides which endpoint receives the result.
// Uses: react-hook-form, zod, qrcode.react, api client, ui/*. Used by: SetupPage, InvitePage.
import { zodResolver } from '@hookform/resolvers/zod'
import { QRCodeSVG } from 'qrcode.react'
import { useEffect, useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { api, call } from '@/api/client'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { PasswordInput } from '@/components/ui/password-input'
import { errorText } from '@/lib/utils'
import { FormError } from './AuthLayout'
import { RecoveryCodes } from './RecoveryCodes'

const schema = z.object({
  email: z.email('Enter a valid email'),
  password: z.string().min(12, 'At least 12 characters'),
})
type Values = z.infer<typeof schema>
type Totp = { secret: string; otpauth_uri: string; sealed: string }

export interface EnrolBody {
  email: string
  password: string
  sealed: string
  code: string
}

export function EnrolForm({
  submit,
  onFinished,
  onStep,
}: {
  submit: (body: EnrolBody) => Promise<{ recovery_codes: string[] }>
  onFinished: () => void
  /** Tells the page which step shows, so its intro can sit on step 1 only. */
  onStep?: (step: 1 | 2 | 3) => void
}) {
  const [creds, setCreds] = useState<Values | null>(null)
  const [totp, setTotp] = useState<Totp | null>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const form = useForm<Values>({ resolver: zodResolver(schema) })
  const step = codes ? 3 : totp ? 2 : 1
  useEffect(() => onStep?.(step), [step, onStep])

  async function next(values: Values) {
    setError('')
    setBusy(true)
    try {
      const t = await call(api.POST('/api/auth/totp/start', { body: { email: values.email } }))
      setCreds(values)
      setTotp(t)
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  async function finish() {
    if (!creds || !totp) return
    setError('')
    setBusy(true)
    try {
      const res = await submit({ ...creds, sealed: totp.sealed, code: code.trim() })
      setCodes(res.recovery_codes)
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  if (codes)
    return (
      <div className="space-y-4">
        <Step n={3} of="Save your recovery codes" />
        <RecoveryCodes codes={codes} onDone={onFinished} />
      </div>
    )

  if (totp) {
    return (
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void finish()
        }}
      >
        <Step n={2} of="Turn on two-factor" />
        <p className="text-sm text-muted">
          Scan this with an authenticator app (any TOTP app works), then type the 6-digit code.
        </p>
        <div className="flex items-start gap-4">
          {/* QR codes need a white background to scan in dark mode too */}
          <div className="rounded-md bg-qr p-2">
            <QRCodeSVG
              value={totp.otpauth_uri}
              size={132}
              bgColor="var(--qr-bg)"
              fgColor="var(--qr-fg)"
            />
          </div>
          <div className="min-w-0 text-sm">
            <div className="text-xs text-muted">Or type this key</div>
            <code className="text-[0.8125rem] leading-relaxed">
              {totp.secret.match(/.{1,4}/g)?.join(' ')}
            </code>
          </div>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="code">Code from the app</Label>
          <Input
            id="code"
            inputMode="numeric"
            autoComplete="one-time-code"
            autoFocus
            maxLength={8}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\s/g, ''))}
            className="font-mono tracking-widest"
          />
        </div>
        {error && <FormError>{error}</FormError>}
        <Button type="submit" disabled={busy || code.trim().length < 6} className="w-full">
          {busy ? 'Creating account…' : 'Create account'}
        </Button>
        <button
          type="button"
          onClick={() => {
            setError('')
            setCode('')
            setTotp(null)
          }}
          className="mx-auto block text-sm text-muted underline underline-offset-2 hover:text-fg"
        >
          Change email or password
        </button>
      </form>
    )
  }

  return (
    <form onSubmit={form.handleSubmit(next)} className="space-y-4" noValidate>
      <Step n={1} of="Your account" />
      <div className="space-y-1.5">
        <Label htmlFor="email">Email</Label>
        <Input
          id="email"
          type="email"
          autoComplete="username"
          autoFocus
          {...form.register('email')}
        />
        {form.formState.errors.email && (
          <p className="text-xs text-critical">{form.formState.errors.email.message}</p>
        )}
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="password">Password</Label>
        <PasswordInput id="password" autoComplete="new-password" {...form.register('password')} />
        {form.formState.errors.password ? (
          <p className="text-xs text-critical">{form.formState.errors.password.message}</p>
        ) : (
          <p className="text-xs text-muted">At least 12 characters.</p>
        )}
      </div>
      {error && <FormError>{error}</FormError>}
      <Button type="submit" disabled={busy} className="w-full">
        {busy ? 'One moment…' : 'Continue'}
      </Button>
    </form>
  )
}

/** The quiet line over each step: where you are of the three, and what this step is. */
function Step({ n, of }: { n: number; of: string }) {
  return (
    <p className="text-xs font-medium tracking-wide text-muted uppercase">
      Step {n} of 3 · {of}
    </p>
  )
}
