// App settings, Email and domain: the DMARC reports mailbox (admins only), the IMAP mailbox the
// DMARC record's rua address delivers to. Server and port (IMAP over TLS), user name, password,
// folder, how often to read it, moving read reports to <folder>/Done, and the alert for unknown
// senders. The password is write-only: once saved it shows as "Saved, encrypted" with Replace,
// and the API never sends it back. Test the connection queues a job; the line beside the buttons
// shows its answer when it is done, or how the last read went.
// Uses: hooks-dmarc, protections/toolParts (StateMark), settingsLayout (Field), lib/unsaved, ui/*,
// lucide-react. Used by: AppSettingsPage.
import { Plug } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type DmarcMailbox,
  type DmarcMailboxIn,
  useDmarcMailbox,
  useSaveDmarcMailbox,
  useTestDmarcMailbox,
} from '@/api/hooks-dmarc'
import type { App } from '@/api/types'
import { useIsAdmin } from '@/components/AdminOnly'
import { Ago } from '@/components/Ago'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { StateMark } from '@/pages/protections/toolParts'
import { Field } from './settingsLayout'

const EVERY: [number, string][] = [
  [1, 'Every hour'],
  [6, 'Every 6 hours'],
  [24, 'Once a day'],
  [0, 'Never'],
]

interface Values {
  host: string
  port: string
  username: string
  password: string
  folder: string
  every: string
  move: boolean
  alert: boolean
}

function start(saved: DmarcMailbox | null | undefined): Values {
  return {
    host: saved?.host ?? '',
    port: String(saved?.port ?? 993),
    username: saved?.username ?? '',
    password: '',
    folder: saved?.folder ?? 'DMARC',
    every: String(saved?.every_hours ?? 1),
    move: saved?.move_done ?? false,
    alert: saved?.alert_unknown ?? true,
  }
}

function changed(v: Values, saved: DmarcMailbox | null | undefined): boolean {
  const s = start(saved)
  const keys = ['host', 'port', 'username', 'folder', 'every', 'move', 'alert'] as const
  return keys.some((k) => v[k] !== s[k]) || v.password !== ''
}

function Connection({ box }: { box: DmarcMailbox }) {
  if (box.test_status === 'queued')
    return <span className="text-meta text-muted">Testing the connection</span>
  if (box.test_status === 'ok' || box.test_status === 'failed')
    return (
      <span
        role="status"
        className={box.test_status === 'ok' ? 'text-meta text-muted' : 'text-meta text-critical'}
      >
        {box.test_message}
      </span>
    )
  if (box.read_status === 'failed')
    return <span className="text-meta text-critical">Last read failed: {box.read_error}</span>
  if (box.read_at)
    return (
      <span className="text-meta text-muted">
        Last read <Ago iso={box.read_at} />: {box.read_new} new report
        {box.read_new === 1 ? '' : 's'}
      </span>
    )
  return null
}

function state(box: DmarcMailbox | null | undefined): 'on' | 'attention' | undefined {
  if (!box) return undefined
  if (box.read_status === 'failed' || box.test_status === 'failed') return 'attention'
  if (box.read_status === 'ok' || box.test_status === 'ok') return 'on'
  return undefined
}

function MailboxForm({ appId, saved }: { appId: number; saved: DmarcMailbox | null }) {
  const save = useSaveDmarcMailbox(appId)
  const test = useTestDmarcMailbox(appId)
  const [v, setV] = useState<Values>(() => start(saved))
  const [replacing, setReplacing] = useState(false)
  const set =
    <K extends keyof Values>(k: K) =>
    (value: Values[K]) =>
      setV((old) => ({ ...old, [k]: value }))
  const dirty = changed(v, saved)
  useUnsaved('DMARC reports mailbox', dirty)
  const showPassword = !saved?.password_set || replacing
  const mark = state(saved)

  function submit() {
    const body: DmarcMailboxIn = {
      host: v.host.trim(),
      port: Number(v.port) || 993,
      username: v.username.trim(),
      folder: v.folder.trim() || 'INBOX',
      every_hours: Number(v.every),
      move_done: v.move,
      alert_unknown: v.alert,
    }
    // Left empty, the saved password is kept.
    if (v.password) body.password = v.password
    save.mutate(body, {
      onSuccess: (data) => {
        setV(start(data))
        setReplacing(false)
        toast.success('Mailbox saved')
      },
      onError: (e) => toast.error(errorText(e)),
    })
  }

  return (
    <div
      id="dmarc-mailbox"
      role="group"
      aria-label="DMARC reports mailbox"
      className="scroll-mt-8 space-y-4 px-6 py-5"
    >
      <div className="space-y-1">
        <div className="flex items-center gap-3">
          <h3 className="text-sm font-semibold">DMARC reports mailbox</h3>
          <StateMark state={mark} label={mark === 'on' ? 'Connected' : 'Needs attention'} />
        </div>
        <p className="text-sm text-muted">
          The mailbox your DMARC record&apos;s rua address delivers to. SecFlash keeps sending
          services and counts, never addresses or message text.
        </p>
      </div>
      <div className="grid grid-cols-[minmax(0,1fr)_8rem] gap-4">
        <Field label="IMAP server" htmlFor="dmarc-host">
          <Input
            id="dmarc-host"
            className="font-mono"
            placeholder="imap.example.com"
            value={v.host}
            onChange={(e) => set('host')(e.target.value)}
          />
        </Field>
        <Field label="Port" htmlFor="dmarc-port">
          <Input
            id="dmarc-port"
            className="font-mono"
            inputMode="numeric"
            value={v.port}
            onChange={(e) => set('port')(e.target.value.replace(/\D/g, ''))}
          />
        </Field>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <Field label="User name" htmlFor="dmarc-user">
          <Input
            id="dmarc-user"
            className="font-mono"
            autoComplete="off"
            value={v.username}
            onChange={(e) => set('username')(e.target.value)}
          />
        </Field>
        <Field label="Password" htmlFor="dmarc-password">
          {showPassword ? (
            <Input
              id="dmarc-password"
              type="password"
              autoComplete="new-password"
              data-1p-ignore
              data-lpignore="true"
              spellCheck={false}
              className="font-mono"
              value={v.password}
              onChange={(e) => set('password')(e.target.value)}
            />
          ) : (
            <div
              id="dmarc-password"
              className="flex h-9 items-center gap-2 rounded-md border border-field-line bg-field px-3 text-sm"
            >
              <span className="flex-1 text-muted">Saved, encrypted</span>
              <button
                type="button"
                className="cursor-pointer text-xs font-medium text-fg underline underline-offset-2"
                onClick={() => setReplacing(true)}
              >
                Replace
              </button>
            </div>
          )}
        </Field>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <Field label="Folder" htmlFor="dmarc-folder">
          <Input
            id="dmarc-folder"
            className="font-mono"
            value={v.folder}
            onChange={(e) => set('folder')(e.target.value)}
          />
        </Field>
        <Field label="Read it" htmlFor="dmarc-every">
          <Select id="dmarc-every" value={v.every} onValueChange={(x) => set('every')(x)}>
            {EVERY.map(([hours, label]) => (
              <option key={hours} value={String(hours)}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <div className="space-y-2">
        <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
          <input
            type="checkbox"
            className="size-4 cursor-pointer accent-brand"
            checked={v.move}
            onChange={(e) => set('move')(e.target.checked)}
          />
          Move read reports to the folder {v.folder.trim() || 'INBOX'}/Done
        </label>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
          <input
            type="checkbox"
            className="size-4 cursor-pointer accent-brand"
            checked={v.alert}
            onChange={(e) => set('alert')(e.target.checked)}
          />
          Alert me when an unknown server sends mail as the domain
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          disabled={save.isPending || !dirty || !v.host.trim() || !v.username.trim()}
          onClick={submit}
        >
          Save
        </Button>
        <Button
          variant="secondary"
          disabled={!saved?.password_set || dirty || test.isPending}
          onClick={() => test.mutate(undefined, { onError: (e) => toast.error(errorText(e)) })}
        >
          <Plug aria-hidden />
          Test the connection
        </Button>
        {saved && <Connection box={saved} />}
      </div>
    </div>
  )
}

export function DmarcMailboxBlock({ app }: { app: App }) {
  const admin = useIsAdmin()
  const query = useDmarcMailbox(app.id, admin)
  if (admin && query.isLoading) return null
  // Members see the empty form, locked by AdminFieldset.
  return <MailboxForm appId={app.id} saved={query.data ?? null} />
}
