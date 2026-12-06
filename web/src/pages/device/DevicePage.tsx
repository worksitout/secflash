// DevicePage (/device, /device?code=XXXX-XXXX): where you allow the secflash command or the VS Code
// add-on to sign in with your SecFlash. Behind the login (two-factor done), without the sidebar.
// Without a code it asks for one; with one it shows the tool, the computer's name, when and from
// where the sign-in started and what its token may do (Editor and installs), then Allow or Deny.
// The token is made for you and handed to the tool, never shown here.
// Uses: hooks-device (useDeviceRequest, useAnswerDevice), AuthLayout, ui/*, lib/utils.
// Used by: src/App.tsx routes.
import { type FormEvent, type ReactNode, useState } from 'react'
import { useSearchParams } from 'react-router'
import { useAnswerDevice, useDeviceRequest } from '@/api/hooks-device'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { ago, errorText } from '@/lib/utils'
import { AuthLayout, FormError } from '@/pages/auth/AuthLayout'

/** A typed code as the link shows it: capitals, XXXX-XXXX ("bcdfghjk" → "BCDF-GHJK"). */
export function cleanCode(text: string): string {
  const raw = text.toUpperCase().replace(/[^A-Z0-9]/g, '')
  return raw.length === 8 ? `${raw.slice(0, 4)}-${raw.slice(4)}` : raw
}

function CodeForm({ onCode, error }: { onCode: (code: string) => void; error?: string }) {
  const [text, setText] = useState('')
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const code = cleanCode(text)
    if (code.length === 9) onCode(code)
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="device-code">Code</Label>
        <Input
          id="device-code"
          autoFocus
          autoComplete="off"
          className="font-mono uppercase"
          placeholder="XXXX-XXXX"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
      </div>
      {error && <FormError>{error}</FormError>}
      <Button type="submit" disabled={cleanCode(text).length !== 9} className="w-full">
        Continue
      </Button>
    </form>
  )
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7rem_1fr] gap-3 border-b border-line py-2.5 last:border-b-0">
      <dt className="text-muted">{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}

export default function DevicePage() {
  const [params, setParams] = useSearchParams()
  const code = cleanCode(params.get('code') ?? '')
  const request = useDeviceRequest(code.length === 9 ? code : '')
  const answer = useAnswerDevice(code)
  const [done, setDone] = useState<'allowed' | 'denied' | null>(null)
  const [error, setError] = useState('')
  const goTo = (next: string) => {
    setDone(null)
    setError('')
    setParams({ code: next })
  }

  if (code.length !== 9)
    return (
      <AuthLayout
        back
        title="Sign in a tool"
        intro="Type the code shown in VS Code or your terminal."
      >
        <CodeForm onCode={goTo} />
      </AuthLayout>
    )
  if (request.isError && !done)
    return (
      <AuthLayout back title="Can't sign in">
        <p className="mb-5 text-sm text-muted">
          {errorText(request.error)} Start again from VS Code or the secflash command, or type the
          new code.
        </p>
        <CodeForm onCode={goTo} />
      </AuthLayout>
    )
  if (!request.data)
    return (
      <AuthLayout back title="Sign in a tool">
        <CardSkeleton lines={4} />
      </AuthLayout>
    )

  const r = request.data
  const who = r.client === 'vscode' ? 'VS Code' : 'the secflash command'
  if (done === 'allowed')
    return (
      <AuthLayout back title={`${r.client_label} is signed in`}>
        <p className="text-sm">Done. You can close this tab.</p>
      </AuthLayout>
    )
  if (done === 'denied')
    return (
      <AuthLayout back title="Denied">
        <p className="text-sm">{r.client_label} got nothing. You can close this tab.</p>
      </AuthLayout>
    )

  const send = (allow: boolean) =>
    answer.mutate(allow, {
      onSuccess: () => setDone(allow ? 'allowed' : 'denied'),
      onError: (err) => setError(errorText(err)),
    })

  return (
    <AuthLayout back title={`Allow ${who} to check code with your SecFlash?`}>
      <dl className="mb-5 text-sm">
        <Row label="Code">
          <span className="font-mono">{code}</span>
          <span className="text-muted"> must match the one {who} shows.</span>
        </Row>
        <Row label="Computer">{r.name || <span className="text-muted">No name sent</span>}</Row>
        <Row label="Started">
          {ago(r.created_at)} from <span className="font-mono text-xs">{r.ip}</span>
        </Row>
        <Row label="It may">
          {r.access}: only check the files and packages it sends. Revoke it any time in MCP →
          Connect → Tokens.
        </Row>
      </dl>
      <p className="mb-5 text-sm text-muted">Only allow it if you started this yourself.</p>
      {error && (
        <div className="mb-4">
          <FormError>{error}</FormError>
        </div>
      )}
      <div className="flex gap-2">
        <Button disabled={answer.isPending} onClick={() => send(true)}>
          Allow
        </Button>
        <Button variant="ghost" disabled={answer.isPending} onClick={() => send(false)}>
          Deny
        </Button>
      </div>
    </AuthLayout>
  )
}
