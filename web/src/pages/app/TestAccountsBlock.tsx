// App settings → Test login → Accounts for the logged-in visit (admins only): two test accounts,
// A and B, each signing in with a login form (page, name, password, optional field selectors) or
// a pasted session (cookie, Authorization value), plus the account's email or ID and the app's
// API address when it is on another origin. Passwords, cookies and
// Authorization values are write-only: the API says whether each is set and never sends one back,
// so a saved one shows as "Saved" and is kept unless something new is typed.
// Uses: hooks-test-accounts, AdminOnly (useIsAdmin), settingsLayout, lib/unsaved, ui/*,
// lucide-react. Used by: AppSettingsPage.
import { Check } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type Slot,
  type TestAccount,
  type TestAccountIn,
  useRemoveTestAccount,
  useSaveTestAccount,
  useTestAccounts,
} from '@/api/hooks-test-accounts'
import type { App } from '@/api/types'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

type Method = 'form' | 'session'
const TEXT = [
  'login_url',
  'username',
  'identifier',
  'user_selector',
  'pass_selector',
  'submit_selector',
  'api_origin',
] as const
const SECRETS = ['password', 'cookie', 'authorization'] as const
type TextKey = (typeof TEXT)[number]
type SecretKey = (typeof SECRETS)[number]
type Values = Record<TextKey | SecretKey, string>

function start(saved: TestAccount | null): Values {
  const text = Object.fromEntries(TEXT.map((k) => [k, saved?.[k] ?? '']))
  return { ...text, password: '', cookie: '', authorization: '' } as Values
}

function Secret({
  id,
  label,
  isSet,
  placeholder,
  value,
  onChange,
}: {
  id: string
  label: string
  isSet: boolean
  placeholder?: string
  value: string
  onChange: (v: string) => void
}) {
  return (
    <Field label={label} htmlFor={id}>
      <Input
        id={id}
        type="password"
        autoComplete="new-password"
        data-1p-ignore
        data-lpignore="true"
        spellCheck={false}
        className="font-mono"
        placeholder={isSet ? 'Saved' : placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  )
}

function AccountForm({
  appId,
  slot,
  saved,
}: {
  appId: number
  slot: Slot
  saved: TestAccount | null
}) {
  const save = useSaveTestAccount(appId)
  const remove = useRemoveTestAccount(appId)
  const name = `Account ${slot.toUpperCase()}`
  const [method, setMethod] = useState<Method>(saved?.method === 'session' ? 'session' : 'form')
  const [v, setV] = useState<Values>(() => start(saved))
  const set = (k: keyof Values) => (value: string) => setV((old) => ({ ...old, [k]: value }))
  const dirty =
    method !== (saved?.method ?? 'form') ||
    TEXT.some((k) => v[k].trim() !== (saved?.[k] ?? '')) ||
    SECRETS.some((k) => v[k] !== '')
  useUnsaved(`Test ${name.toLowerCase()}`, dirty)
  const busy = save.isPending || remove.isPending
  const id = (field: string) => `ta-${slot}-${field}`
  const text = (k: TextKey, label: string, placeholder?: string, mono = false) => (
    <Field label={label} htmlFor={id(k)}>
      <Input
        id={id(k)}
        className={mono ? 'font-mono' : undefined}
        placeholder={placeholder}
        value={v[k]}
        onChange={(e) => set(k)(e.target.value)}
      />
    </Field>
  )

  function submit() {
    const body: TestAccountIn = { method }
    for (const k of TEXT) body[k] = v[k].trim()
    // A secret left empty is left out: the saved one is kept.
    for (const k of SECRETS) if (v[k]) body[k] = v[k]
    save.mutate(
      { slot, body },
      {
        onSuccess: (data) => {
          setV(start(data[slot] ?? null))
          toast.success(`${name} saved`)
        },
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  return (
    <div role="group" aria-label={name} className="space-y-4">
      <div className="flex items-center gap-3">
        <h4 className="text-body font-semibold">{name}</h4>
        {saved?.ready ? (
          <span className="inline-flex items-center gap-1 text-meta text-muted">
            <Check className="size-3.5 text-ok" aria-hidden /> Set
          </span>
        ) : (
          <span className="text-meta text-muted">Not set</span>
        )}
      </div>
      <div className="grid grid-cols-[12rem_1fr] gap-4">
        <Field label="Sign in with" htmlFor={id('method')}>
          <Select
            id={id('method')}
            value={method}
            onValueChange={(value) => setMethod(value as Method)}
          >
            <option value="form">Login form</option>
            <option value="session">Pasted session</option>
          </Select>
        </Field>
        {method === 'form' && text('login_url', 'Login page', 'https://app.example/login')}
      </div>
      {method === 'form' ? (
        <>
          <div className="grid grid-cols-2 gap-4">
            {text('username', 'Login name')}
            <Secret
              id={id('password')}
              label="Password"
              isSet={Boolean(saved?.password_set)}
              value={v.password}
              onChange={set('password')}
            />
          </div>
          <div className="grid grid-cols-3 gap-4">
            {text('user_selector', 'Name field', 'Found by itself', true)}
            {text('pass_selector', 'Password field', 'Found by itself', true)}
            {text('submit_selector', 'Submit button', 'Found by itself', true)}
          </div>
        </>
      ) : (
        <div className="grid grid-cols-2 gap-4">
          <Secret
            id={id('cookie')}
            label="Cookie"
            isSet={Boolean(saved?.cookie_set)}
            placeholder="name=value; name2=value2"
            value={v.cookie}
            onChange={set('cookie')}
          />
          <Secret
            id={id('authorization')}
            label="Authorization value"
            isSet={Boolean(saved?.authorization_set)}
            placeholder="Bearer …"
            value={v.authorization}
            onChange={set('authorization')}
          />
        </div>
      )}
      <div className="grid grid-cols-2 gap-4">
        {text('identifier', 'Email or user ID of this account')}
        {text('api_origin', 'API address', 'https://api.example.com')}
      </div>
      <div className="flex gap-2">
        <Button variant="secondary" disabled={busy || !dirty} onClick={submit}>
          Save
        </Button>
        {saved && (
          <Button
            variant="ghost"
            disabled={busy}
            onClick={() =>
              remove.mutate(slot, {
                onSuccess: () => {
                  setV(start(null))
                  toast.success(`${name} removed`)
                },
                onError: (e) => toast.error(errorText(e)),
              })
            }
          >
            Remove
          </Button>
        )}
      </div>
    </div>
  )
}

export function TestAccountsBlock({ app }: { app: App }) {
  // Only an admin may read them; for a member the block stays locked and empty.
  const admin = useIsAdmin()
  const { data } = useTestAccounts(app.id, admin)
  const loaded = data ? 'loaded' : 'empty'
  return (
    <SettingsBlock id="test-accounts" title="Accounts for the logged-in visit">
      <AccountForm key={`a-${loaded}`} appId={app.id} slot="a" saved={data?.a ?? null} />
      <div className="border-t border-line pt-4">
        <AccountForm key={`b-${loaded}`} appId={app.id} slot="b" saved={data?.b ?? null} />
      </div>
    </SettingsBlock>
  )
}
