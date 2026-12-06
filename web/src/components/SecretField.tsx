// SecretField: a write-only setting (API key, password, webhook URL). When set it shows "Set" with
// Replace and Clear; the API never sends the value back with the settings. Saving sends only what
// was typed. With revealKey (an Integrations key), the saved key reads "•••••••• Saved" and Show
// asks for a fresh authenticator code, then shows it for 30 seconds (RevealSecret).
// onReplace swaps in a custom editor (Telegram's token + chat ID) instead of the one input.
// If onSave returns a promise of false (the save failed), the typed value is kept for a retry.
// Clear asks first: a saved key can't be read back to put it in again.
// Uses: ConfirmDialog, RevealSecret, ui/input, ui/button, lucide-react. Used by: the Integrations
// pop-up's fields, App settings (custom header, deep-scan login), Users (sign-in provider).
import { Check, Eye, KeyRound } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { RevealSecret } from '@/components/RevealSecret'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'

export function SecretField({
  id,
  label,
  help,
  isSet,
  busy,
  placeholder,
  revealKey,
  onSave,
  onClear,
  onReplace,
}: {
  id: string
  label: string
  help?: string
  isSet: boolean
  busy?: boolean
  placeholder?: string
  /** The setting's API name: a saved value can be shown again with a fresh 2FA code. */
  revealKey?: string
  onSave: (value: string) => void | Promise<boolean>
  onClear: () => void
  onReplace?: () => void
}) {
  const [editing, setEditing] = useState(false)
  const [revealing, setRevealing] = useState(false)
  const [clearing, setClearing] = useState(false)
  const [value, setValue] = useState('')
  const showInput = editing || !isSet

  async function save() {
    if (!value.trim()) return
    if ((await onSave(value.trim())) === false) return
    setValue('')
    setEditing(false)
  }

  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      {showInput ? (
        <div className="flex gap-2">
          <Input
            id={id}
            type="password"
            autoComplete="new-password"
            data-1p-ignore
            data-lpignore="true"
            spellCheck={false}
            placeholder={placeholder ?? 'Paste the value'}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && save()}
            className="max-w-md font-mono"
          />
          <Button disabled={busy || !value.trim()} onClick={save}>
            Save
          </Button>
          {isSet && (
            <Button variant="ghost" onClick={() => setEditing(false)}>
              Cancel
            </Button>
          )}
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <span
              id={id}
              className="inline-flex h-9 items-center gap-2 rounded-md border border-line bg-raised px-3 text-sm"
            >
              <KeyRound className="size-4 text-muted" aria-hidden />
              {revealKey ? (
                <>
                  <span aria-hidden className="font-mono tracking-widest text-muted">
                    ••••••••
                  </span>
                  Saved
                </>
              ) : (
                <>
                  <Check className="size-4 text-ok" aria-hidden />
                  Set
                </>
              )}
            </span>
            {revealKey && !revealing && (
              <Button variant="secondary" disabled={busy} onClick={() => setRevealing(true)}>
                <Eye aria-hidden /> Show
              </Button>
            )}
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => (onReplace ? onReplace() : setEditing(true))}
            >
              Replace
            </Button>
            <Button variant="destructive" disabled={busy} onClick={() => setClearing(true)}>
              Clear
            </Button>
          </div>
          {revealKey && revealing && (
            <RevealSecret id={id} settingKey={revealKey} onDone={() => setRevealing(false)} />
          )}
          <ConfirmDialog
            open={clearing}
            onOpenChange={setClearing}
            title={`Clear ${label}?`}
            description="The saved value is removed, and what uses it stops working until you add it again. This cannot be undone."
            confirm="Clear"
            pending={busy}
            onConfirm={() => {
              setClearing(false)
              onClear()
            }}
          />
        </>
      )}
      {help && <p className="text-xs text-muted">{help}</p>}
    </div>
  )
}
