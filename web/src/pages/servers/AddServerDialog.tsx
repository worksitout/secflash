// AddServerDialog: the "Add server" button and its form (name, host or IP, SSH port). The API
// refuses private, internal and duplicate hosts; its message shows under the form.
// Uses: hooks-servers, ui/dialog, ui/input, ui/button, sonner. Used by: ServersPage.
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useAddServer } from '@/api/hooks-servers'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { errorText } from '@/lib/utils'

export function AddServerDialog() {
  const add = useAddServer()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const portNum = Number(port)
  const valid =
    name.trim() && host.trim() && Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535

  function reset(next: boolean) {
    setOpen(next)
    if (!next) {
      add.reset()
      setName('')
      setHost('')
      setPort('22')
    }
  }

  function submit(e: React.FormEvent) {
    e.preventDefault()
    add.mutate(
      { name: name.trim(), host: host.trim(), ssh_port: portNum },
      {
        onSuccess: (s) => {
          toast.success(`${s.name} added`)
          reset(false)
          void navigate(`/servers/${s.id}`)
        },
      },
    )
  }

  return (
    <Dialog open={open} onOpenChange={reset}>
      <Button onClick={() => setOpen(true)}>
        <Plus aria-hidden /> Add server
      </Button>
      <DialogContent>
        <DialogTitle>Add a server</DialogTitle>
        <DialogDescription>
          A box you run, by its public host name or IP. Audits check it from the outside.
        </DialogDescription>
        <form className="mt-5 space-y-4" onSubmit={submit}>
          <div>
            <Label htmlFor="server-name">Name</Label>
            <Input
              id="server-name"
              autoFocus
              maxLength={120}
              placeholder="Web box"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div>
            <Label htmlFor="server-host">Host or IP</Label>
            <Input
              id="server-host"
              className="font-mono"
              maxLength={255}
              placeholder="box.example.com"
              value={host}
              onChange={(e) => setHost(e.target.value)}
            />
          </div>
          <div>
            <Label htmlFor="server-port">SSH port</Label>
            <Input
              id="server-port"
              className="w-28 font-mono"
              inputMode="numeric"
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
          </div>
          {add.isError && <p className="text-sm text-critical">{errorText(add.error)}</p>}
          <div className="flex justify-end gap-2">
            <DialogClose asChild>
              <Button variant="ghost" type="button">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" disabled={!valid || add.isPending}>
              Add server
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
