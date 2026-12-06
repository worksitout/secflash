// HeartbeatDialog: the pop-up that makes or changes a heartbeat (name, project, the app or server
// it is about, how often a ping is expected, the grace, paused), and after making one shows its
// ping address. PingAddress is that address, shown once, with a copy button, one line linking to
// the install docs when other machines can't reach SecFlash's address, and the copy-paste
// examples (cron, systemd, GitHub Actions). PingAddressDialog shows it after "New ping address".
// Uses: hooks-heartbeats, hooks-servers, lib/monitorScope, CodeBlock (CodeBlock, CopyButton),
// ui (dialog, input, select, tabs, button), heartbeatText, sonner.
// Used by: HeartbeatsPage.
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import {
  type Heartbeat,
  type HeartbeatCreated,
  type HeartbeatInput,
  useCreateHeartbeat,
  useSaveHeartbeat,
} from '@/api/hooks-heartbeats'
import { useServers } from '@/api/hooks-servers'
import { CodeBlock, CopyButton } from '@/components/CodeBlock'
import { Button } from '@/components/ui/button'
import { DialogContent, DialogFrame, DialogTitle } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useMonitorScope } from '@/lib/monitorScope'
import { errorText } from '@/lib/utils'
import { examples, split, type Unit, UNIT_MINUTES } from './heartbeatText'

export const REACH_DOCS = '/docs/install#address'

export function PingAddress({ url, reachable }: { url: string; reachable: boolean }) {
  const list = examples(url)
  return (
    <div className="space-y-4">
      <div>
        <Label className="mb-1.5">Ping address</Label>
        <div className="flex items-center gap-2">
          <code
            data-testid="ping-url"
            className="min-w-0 flex-1 truncate rounded-md border border-line bg-raised px-3 py-2 font-mono text-table"
          >
            {url}
          </code>
          <CopyButton text={url} variant="default" ariaLabel="Copy the ping address" />
        </div>
        <p className="mt-1.5 text-meta text-muted">
          Shown once. Add /start or /fail to the end to report a start or a failure.
        </p>
        {!reachable && (
          <p className="mt-1 text-meta text-muted" data-testid="reach-note">
            Other machines can’t reach this address.{' '}
            <Link to={REACH_DOCS}>Open SecFlash at your server’s own address</Link>
          </p>
        )}
      </div>
      <Tabs defaultValue={list[0].id}>
        <TabsList>
          {list.map((e) => (
            <TabsTrigger key={e.id} value={e.id}>
              {e.label}
            </TabsTrigger>
          ))}
        </TabsList>
        {list.map((e) => (
          <TabsContent key={e.id} value={e.id} className="space-y-2">
            <p className="text-meta text-muted">{e.where}</p>
            <CodeBlock text={e.code} />
          </TabsContent>
        ))}
      </Tabs>
    </div>
  )
}

export function PingAddressDialog({
  name,
  created,
  onDone,
}: {
  name: string
  created: HeartbeatCreated
  onDone: () => void
}) {
  return (
    <DialogFrame title={name} className="max-w-2xl" footer={<Button onClick={onDone}>Done</Button>}>
      <PingAddress url={created.ping_url} reachable={created.reachable} />
    </DialogFrame>
  )
}

function TimingField({
  id,
  label,
  minutes,
  onChange,
}: {
  id: string
  label: string
  minutes: number
  onChange: (minutes: number) => void
}) {
  const start = split(minutes)
  const [amount, setAmount] = useState(String(start.amount))
  const [unit, setUnit] = useState<Unit>(start.unit)
  function change(a: string, u: Unit) {
    setAmount(a)
    setUnit(u)
    const n = Number(a)
    onChange(Number.isInteger(n) && n > 0 ? n * UNIT_MINUTES[u] : 0)
  }
  return (
    <div>
      <Label htmlFor={id} className="mb-1.5">
        {label}
      </Label>
      <div className="flex gap-2">
        <Input
          id={id}
          type="number"
          min={1}
          required
          className="w-24"
          value={amount}
          onChange={(e) => change(e.target.value, unit)}
        />
        <Select
          aria-label={`${label}: unit`}
          value={unit}
          onValueChange={(v) => change(amount, v as Unit)}
          className="w-32"
        >
          <option value="minutes">minutes</option>
          <option value="hours">hours</option>
          <option value="days">days</option>
        </Select>
      </div>
    </div>
  )
}

const NONE = ''

export function HeartbeatDialog({
  editing,
  onDone,
}: {
  /** The heartbeat to change; without one, a new one is made. */
  editing?: Heartbeat
  onDone: () => void
}) {
  const scope = useMonitorScope()
  const servers = useServers()
  const create = useCreateHeartbeat()
  const save = useSaveHeartbeat()
  const [created, setCreated] = useState<HeartbeatCreated | null>(null)
  const [name, setName] = useState(editing?.name ?? '')
  const [projectId, setProjectId] = useState<number | null>(
    editing?.project_id ?? scope.projectId ?? scope.projects[0]?.id ?? null,
  )
  const [appId, setAppId] = useState<number | null>(editing?.app_id ?? scope.appId ?? null)
  const [serverId, setServerId] = useState<number | null>(editing?.server_id ?? null)
  const [every, setEvery] = useState(editing?.every_minutes ?? 1440)
  const [grace, setGrace] = useState(editing?.grace_minutes ?? 60)
  const [paused, setPaused] = useState(editing?.paused ?? false)

  if (created)
    return <PingAddressDialog name={created.heartbeat.name} created={created} onDone={onDone} />

  const apps = scope.apps.filter((a) => a.project_id === projectId)
  const pending = create.isPending || save.isPending
  const ready = name.trim() !== '' && projectId !== null && every > 0 && grace > 0

  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (projectId === null) return
    const body: HeartbeatInput = {
      name: name.trim(),
      project_id: projectId,
      app_id: apps.some((a) => a.id === appId) ? appId : null,
      server_id: serverId,
      every_minutes: every,
      grace_minutes: grace,
      paused,
    }
    const onError = (err: unknown) => toast.error(errorText(err))
    if (editing) {
      save.mutate(
        { id: editing.id, body },
        { onSuccess: () => (toast.success('Heartbeat saved'), onDone()), onError },
      )
    } else {
      create.mutate(body, { onSuccess: setCreated, onError })
    }
  }

  return (
    <DialogContent aria-describedby={undefined} className="max-w-lg">
      <DialogTitle>{editing ? 'Edit heartbeat' : 'New heartbeat'}</DialogTitle>
      <form onSubmit={submit} className="mt-5 space-y-4">
        <div>
          <Label htmlFor="hb-name" className="mb-1.5">
            Name
          </Label>
          <Input
            id="hb-name"
            autoFocus
            required
            maxLength={120}
            placeholder="Nightly backup"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="hb-project" className="mb-1.5">
            Project
          </Label>
          <Select
            id="hb-project"
            value={projectId ?? NONE}
            onValueChange={(v) => setProjectId(Number(v))}
            options={scope.projects.map((p) => ({ value: p.id, label: p.name }))}
          />
        </div>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <Label htmlFor="hb-app" className="mb-1.5">
              App
            </Label>
            <Select
              id="hb-app"
              value={appId ?? NONE}
              onValueChange={(v) => setAppId(v ? Number(v) : null)}
              options={[
                { value: NONE, label: 'None' },
                ...apps.map((a) => ({ value: a.id, label: a.name })),
              ]}
            />
          </div>
          <div>
            <Label htmlFor="hb-server" className="mb-1.5">
              Server
            </Label>
            <Select
              id="hb-server"
              value={serverId ?? NONE}
              onValueChange={(v) => setServerId(v ? Number(v) : null)}
              options={[
                { value: NONE, label: 'None' },
                ...(servers.data ?? []).map((s) => ({ value: s.id, label: s.name })),
              ]}
            />
          </div>
        </div>
        <div className="grid grid-cols-2 gap-4">
          <TimingField id="hb-every" label="Expected every" minutes={every} onChange={setEvery} />
          <TimingField id="hb-grace" label="Grace" minutes={grace} onChange={setGrace} />
        </div>
        {editing && (
          <label className="flex items-center gap-2 text-body">
            <input type="checkbox" checked={paused} onChange={(e) => setPaused(e.target.checked)} />
            Paused
          </label>
        )}
        <Button type="submit" disabled={pending || !ready}>
          {editing ? 'Save' : 'Create heartbeat'}
        </Button>
      </form>
    </DialogContent>
  )
}
