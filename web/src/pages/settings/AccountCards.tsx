// The self-service cards on Settings → Account: change your password (the current one first; every
// other session is logged out), change your email (your password, then a link sent to the new
// address when email is set up, or a code from your authenticator app when it isn't; the link
// lands back here with ?confirm_email=… and is confirmed while you are logged in), and move
// two-factor to a new phone (password and current code, scan the new QR, a code from the new app,
// new recovery codes shown once). There is no way to turn two-factor off.
// Uses: api client, hooks.useMe, qrcode.react, RecoveryCodes, ui/*, lib/utils.
// Used by: AccountTab.
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Mail, Smartphone } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { api, call } from '@/api/client'
import { useMe } from '@/api/hooks'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/input'
import { PasswordInput } from '@/components/ui/password-input'
import { Skeleton } from '@/components/ui/skeleton'
import { errorText } from '@/lib/utils'
import { RecoveryCodes } from '@/pages/auth/RecoveryCodes'

function ErrorLine({ text }: { text: string }) {
  if (!text) return null
  return (
    <p role="alert" className="text-sm text-critical-text">
      {text}
    </p>
  )
}

function CodeInput({
  id,
  label,
  value,
  onChange,
}: {
  id: string
  label: string
  value: string
  onChange: (v: string) => void
}) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        inputMode="numeric"
        autoComplete="one-time-code"
        required
        maxLength={8}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-40 font-mono"
      />
    </div>
  )
}

/** A form's busy flag and error line around one API call. */
function useSubmit() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function run(fn: () => Promise<void>) {
    setBusy(true)
    setError('')
    try {
      await fn()
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}

export function PasswordCard() {
  const [open, setOpen] = useState(false)
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const { busy, error, run } = useSubmit()

  return (
    <Card>
      <CardHeader>
        <CardTitle>Password</CardTitle>
      </CardHeader>
      <CardBody className="space-y-3">
        {open ? (
          <form
            className="max-w-sm space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              void run(async () => {
                await call(
                  api.POST('/api/auth/account/password', {
                    body: { current_password: current, new_password: next },
                  }),
                )
                toast.success('Password changed. Your other sessions were logged out.')
                setOpen(false)
                setCurrent('')
                setNext('')
              })
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="pw-current">Current password</Label>
              <PasswordInput
                id="pw-current"
                autoComplete="current-password"
                required
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pw-new">New password (12 characters or more)</Label>
              <PasswordInput
                id="pw-new"
                autoComplete="new-password"
                required
                minLength={12}
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
            </div>
            <ErrorLine text={error} />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !current || next.length < 12}>
                Change password
              </Button>
              <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
                Cancel
              </Button>
            </div>
          </form>
        ) : (
          <>
            <p className="max-w-lg text-sm text-muted">
              Changing it logs you out everywhere else. A password seen in a data breach is refused.
            </p>
            <Button variant="secondary" onClick={() => setOpen(true)}>
              <KeyRound /> Change password
            </Button>
          </>
        )}
      </CardBody>
    </Card>
  )
}

/** Confirms the link from the email once, when the page opens with ?confirm_email=… */
function useConfirmEmailLink() {
  const [params, setParams] = useSearchParams()
  const qc = useQueryClient()
  const token = params.get('confirm_email')
  const done = useRef(false)
  useEffect(() => {
    if (!token || done.current) return
    done.current = true
    call(api.POST('/api/auth/account/email/confirm', { body: { token } }))
      .then((r) => {
        toast.success(`Your email is now ${r.email}`)
        void qc.invalidateQueries({ queryKey: ['me'] })
      })
      .catch((e) => toast.error(errorText(e)))
      .finally(() => setParams({}, { replace: true }))
  }, [token, qc, setParams])
}

export function EmailCard() {
  useConfirmEmailLink()
  const me = useMe()
  const qc = useQueryClient()
  const method = useQuery({
    queryKey: ['email-method'],
    queryFn: () => call(api.GET('/api/auth/account/email-method')),
  })
  const [open, setOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [sentTo, setSentTo] = useState('')
  const { busy, error, run } = useSubmit()
  const byCode = method.data?.method === 'code'

  return (
    <Card>
      <CardHeader>
        <CardTitle>Email</CardTitle>
      </CardHeader>
      <CardBody className="space-y-3">
        {me.data ? (
          <div className="text-sm">{me.data.email}</div>
        ) : (
          <Skeleton className="h-5 w-48" />
        )}
        {sentTo && (
          <p className="text-sm text-muted">
            We sent a link to {sentTo}. Open it in this browser while logged in to finish. It works
            for an hour.
          </p>
        )}
        {open ? (
          <form
            className="max-w-sm space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              void run(async () => {
                const r = await call(
                  api.POST('/api/auth/account/email', {
                    body: { new_email: email.trim(), password, code: code.trim() },
                  }),
                )
                if (r.status === 'changed') {
                  toast.success(`Your email is now ${r.email}`)
                  void qc.invalidateQueries({ queryKey: ['me'] })
                } else setSentTo(r.email)
                setOpen(false)
                setPassword('')
                setCode('')
              })
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="email-new">New email</Label>
              <Input
                id="email-new"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="email-pw">Password</Label>
              <PasswordInput
                id="email-pw"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {byCode && (
              <CodeInput
                id="email-code"
                label="Code from your app"
                value={code}
                onChange={setCode}
              />
            )}
            <p className="text-xs text-muted">
              {byCode
                ? 'Email isn’t set up in Integrations, so a code from your authenticator app confirms it.'
                : 'We send a link to the new address; your email changes when you open it.'}
            </p>
            <ErrorLine text={error} />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !email.trim() || !password}>
                {byCode ? 'Change email' : 'Send link'}
              </Button>
              <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
                Cancel
              </Button>
            </div>
          </form>
        ) : (
          <Button variant="secondary" onClick={() => setOpen(true)}>
            <Mail /> Change email
          </Button>
        )}
      </CardBody>
    </Card>
  )
}

type Totp = { secret: string; otpauth_uri: string; sealed: string }

export function TwoFactorCard() {
  const [step, setStep] = useState<'idle' | 'prove' | 'scan'>('idle')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [totp, setTotp] = useState<Totp | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const { busy, error, run } = useSubmit()
  const reset = () => {
    setStep('idle')
    setPassword('')
    setCode('')
    setTotp(null)
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Two-factor login</CardTitle>
      </CardHeader>
      <CardBody className="space-y-3">
        {codes ? (
          <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />
        ) : step === 'prove' ? (
          <form
            className="max-w-sm space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              void run(async () => {
                const t = await call(
                  api.POST('/api/auth/account/two-factor/start', {
                    body: { password, code: code.trim() },
                  }),
                )
                setTotp(t)
                setCode('')
                setStep('scan')
              })
            }}
          >
            <p className="text-sm text-muted">
              Confirm it’s you: your password and a code from the app you use now.
            </p>
            <div className="space-y-1.5">
              <Label htmlFor="tf-pw">Password</Label>
              <PasswordInput
                id="tf-pw"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <CodeInput
              id="tf-old"
              label="Code from your current app"
              value={code}
              onChange={setCode}
            />
            <ErrorLine text={error} />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !password || code.trim().length < 6}>
                Next
              </Button>
              <Button type="button" variant="ghost" onClick={reset}>
                Cancel
              </Button>
            </div>
          </form>
        ) : step === 'scan' && totp ? (
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              void run(async () => {
                const r = await call(
                  api.POST('/api/auth/account/two-factor/confirm', {
                    body: { sealed: totp.sealed, code: code.trim() },
                  }),
                )
                reset()
                setCodes(r.recovery_codes)
                toast.success('Two-factor moved. The old app’s codes no longer work.')
              })
            }}
          >
            <p className="text-sm text-muted">
              Scan this with the authenticator app on your new phone, then type its 6-digit code.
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
                <code className="break-all text-[0.8125rem]">{totp.secret}</code>
              </div>
            </div>
            <CodeInput id="tf-new" label="Code from the new app" value={code} onChange={setCode} />
            <ErrorLine text={error} />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || code.trim().length < 6}>
                Move two-factor
              </Button>
              <Button type="button" variant="ghost" onClick={reset}>
                Cancel
              </Button>
            </div>
          </form>
        ) : (
          <>
            <p className="max-w-lg text-sm text-muted">
              Two-factor is always on. New phone? Move it here: the old app’s codes stop working and
              you get new recovery codes.
            </p>
            <Button variant="secondary" onClick={() => setStep('prove')}>
              <Smartphone /> Move to a new phone
            </Button>
          </>
        )}
      </CardBody>
    </Card>
  )
}
