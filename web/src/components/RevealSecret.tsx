// RevealSecret: shows one saved key after a fresh authenticator code. It asks for the code inline,
// then shows the key in the mono font with Copy, and hides it again after 30 seconds, on Hide or
// when the pop-up closes (the value lives only in this component's state, never in the cache).
// A wrong or reused code says so; too many count toward the login lockout (the API decides).
// Uses: hooks-alerts (useRevealSecret), CodeBlock (CopyButton), ui/input, ui/button, lucide-react.
// Used by: SecretField (when it gets a revealKey).
import { EyeOff } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useRevealSecret } from '@/api/hooks-alerts'
import { CopyButton } from '@/components/CodeBlock'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { errorText } from '@/lib/utils'

/** How long a shown key stays on screen. */
export const SHOW_SECONDS = 30

export function RevealSecret({
  id,
  settingKey,
  onDone,
}: {
  id: string
  /** The setting's name in the API (one of SECRET_KEYS). */
  settingKey: string
  onDone: () => void
}) {
  const reveal = useRevealSecret()
  const [code, setCode] = useState('')
  const [value, setValue] = useState<string | null>(null)
  const [error, setError] = useState('')

  // The latest onDone, so a parent re-render doesn't restart the 30 seconds.
  const done = useRef(onDone)
  useEffect(() => {
    done.current = onDone
  })
  useEffect(() => {
    if (value === null) return
    const t = window.setTimeout(() => done.current(), SHOW_SECONDS * 1000)
    return () => window.clearTimeout(t)
  }, [value])

  async function show() {
    if (!code.trim()) return
    setError('')
    try {
      setValue(await reveal.mutateAsync({ key: settingKey, code: code.trim() }))
      setCode('')
      reveal.reset()
    } catch (e) {
      setError(errorText(e))
    }
  }

  if (value !== null) {
    return (
      <div className="space-y-2">
        <code
          id={`${id}-value`}
          aria-label="Saved key"
          className="block w-full break-all rounded-sm border border-line bg-raised px-2.5 py-2 font-mono text-xs"
        >
          {value}
        </code>
        <div className="flex items-center gap-2">
          <CopyButton text={value} />
          <Button variant="ghost" size="sm" onClick={onDone}>
            <EyeOff aria-hidden /> Hide
          </Button>
          <span className="text-xs text-muted">Hides by itself after {SHOW_SECONDS} seconds.</span>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-1.5">
      <label htmlFor={`${id}-code`} className="block text-xs text-muted">
        To show the key, type a current code from your authenticator app.
      </label>
      <div className="flex gap-2">
        <Input
          id={`${id}-code`}
          autoFocus
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={8}
          placeholder="123456"
          value={code}
          onChange={(e) => setCode(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void show()
          }}
          className="w-32 font-mono"
        />
        <Button variant="secondary" disabled={reveal.isPending || !code.trim()} onClick={show}>
          Show key
        </Button>
        <Button variant="ghost" onClick={onDone}>
          Cancel
        </Button>
      </div>
      {error && (
        <p role="alert" className="text-xs text-critical">
          {error}
        </p>
      )}
    </div>
  )
}
