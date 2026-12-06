// AccountTab, in three groups. Profile: your name (shown on issues) and email side by side, then
// the weekly digest opt-in (only while lib/digest's WEEKLY_DIGEST_ON is on). Sign-in: password and your link to the sign-in provider (when one is
// set up) side by side, then two-factor and new recovery codes (shown once) at full width. Then
// your login sessions. New codes ask again who you are first: the password or a current
// authenticator code.
// Uses: AccountCards, NameCard, ProviderLinkCard, DigestOptInCard, SessionsCard, SettingsGroup,
// lib/digest, api client, RecoveryCodes, ui/*.
// Used by: SettingsPage.
import { KeyRound } from 'lucide-react'
import { useState } from 'react'
import { api, call } from '@/api/client'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/input'
import { PasswordInput } from '@/components/ui/password-input'
import { cn, errorText } from '@/lib/utils'
import { RecoveryCodes } from '@/pages/auth/RecoveryCodes'
import { EmailCard, PasswordCard, TwoFactorCard } from './AccountCards'
import { WEEKLY_DIGEST_ON } from '@/lib/digest'
import { DigestOptInCard } from './DigestOptInCard'
import { NameCard } from './NameCard'
import { ProviderLinkCard } from './ProviderLinkCard'
import { SessionsCard } from './SessionsCard'
import { Pair, SettingsGroup } from './SettingsGroup'

type Proof = 'password' | 'code'

/** "Confirm it's you" before new recovery codes: the password, or a current authenticator code. */
function ConfirmIdentity({
  onCodes,
  onCancel,
}: {
  onCodes: (codes: string[]) => void
  onCancel: () => void
}) {
  const [proof, setProof] = useState<Proof>('password')
  const [value, setValue] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      // Only the chosen proof is filled in; the server checks that one.
      const body =
        proof === 'password' ? { password: value, code: '' } : { password: '', code: value.trim() }
      const res = await call(api.POST('/api/auth/recovery-codes', { body }))
      onCodes(res.recovery_codes)
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="max-w-sm space-y-3">
      <p className="text-sm text-muted">Confirm it’s you first.</p>
      <div
        role="group"
        aria-label="Confirm with"
        className="inline-flex rounded-md border border-line"
      >
        {(
          [
            ['password', 'Password'],
            ['code', 'Authenticator code'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            aria-pressed={proof === id}
            onClick={() => {
              setProof(id)
              setValue('')
              setError('')
            }}
            className={cn(
              'px-3 py-1.5 text-sm first:rounded-l-md last:rounded-r-md',
              proof === id
                ? 'state-on'
                : 'text-muted hover:bg-active-hover hover:text-fg active:bg-active-press',
            )}
          >
            {label}
          </button>
        ))}
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="reauth">{proof === 'password' ? 'Password' : 'Code from your app'}</Label>
        {proof === 'password' ? (
          <PasswordInput
            id="reauth"
            autoComplete="current-password"
            autoFocus
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        ) : (
          <Input
            id="reauth"
            inputMode="numeric"
            autoComplete="one-time-code"
            autoFocus
            required
            maxLength={8}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            className="font-mono"
          />
        )}
      </div>
      {error && (
        <p role="alert" className="text-sm text-critical">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy || !value.trim()}>
          <KeyRound /> Make new codes
        </Button>
        <Button type="button" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  )
}

export function AccountTab() {
  const [codes, setCodes] = useState<string[] | null>(null)
  const [confirming, setConfirming] = useState(false)

  return (
    <div className="space-y-10">
      <SettingsGroup title="Profile">
        <Pair>
          <NameCard />
          <EmailCard />
        </Pair>
        {WEEKLY_DIGEST_ON && (
          <Pair>
            <DigestOptInCard />
          </Pair>
        )}
      </SettingsGroup>
      <SettingsGroup title="Sign-in">
        <Pair>
          <PasswordCard />
          <ProviderLinkCard />
        </Pair>
        <TwoFactorCard />
        <Card>
          <CardHeader>
            <CardTitle>Recovery codes</CardTitle>
          </CardHeader>
          <CardBody className="space-y-4">
            {codes ? (
              <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />
            ) : (
              <>
                <p className="max-w-lg text-sm text-muted">
                  Making new codes turns the old ones off. Use one if you lose your authenticator
                  app.
                </p>
                {confirming ? (
                  <ConfirmIdentity
                    onCodes={(c) => {
                      setConfirming(false)
                      setCodes(c)
                    }}
                    onCancel={() => setConfirming(false)}
                  />
                ) : (
                  <Button variant="secondary" onClick={() => setConfirming(true)}>
                    <KeyRound /> New recovery codes
                  </Button>
                )}
              </>
            )}
          </CardBody>
        </Card>
      </SettingsGroup>
      <SettingsGroup title="Where you're logged in">
        <SessionsCard />
      </SettingsGroup>
    </div>
  )
}
