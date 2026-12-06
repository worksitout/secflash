// NewToken (MCP → Connect → Tokens, after Create a token): the form that makes a token: its name,
// what it may do with each tool and when it expires. It starts from the MCP defaults (read only
// unless an admin changed them; a member's without the admin-only tools). The new token is shown
// once, in a pop-up (a DialogFrame), with the Claude Code command and one-click Cursor / VS Code
// links filled in; closing it, or Cancel, closes the form.
// Uses: AdminOnly (useIsAdmin), hooks-mcp, ToolPermissions, WithCatalogue, AddressNote,
// lib/mcpConnect, CodeBlock, ui/*. Used by: ConnectBlock.
import { useState } from 'react'
import { toast } from 'sonner'
import { useIsAdmin } from '@/components/AdminOnly'
import {
  type McpExpiry,
  type McpModes,
  useCreateMcpToken,
  useMcpCatalogue,
  useMcpDefaults,
} from '@/api/hooks-mcp'
import { CodeBlock } from '@/components/CodeBlock'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogDescription, DialogFrame } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { claudeCodeCommand, cursorInstallUrl, mcpUrl, vscodeInstallUrl } from '@/lib/mcpConnect'
import { errorText } from '@/lib/utils'
import { AddressNote } from '@/pages/mcp/AddressNote'
import { ToolPermissions, accessOf, presetModes } from '@/pages/mcp/ToolPermissions'
import { WithCatalogue } from '@/pages/mcp/WithCatalogue'

const EXPIRY: [string, string][] = [
  ['', 'Never (until revoked)'],
  ['30', 'In 30 days'],
  ['90', 'In 90 days'],
  ['365', 'In a year'],
]

/** `onClose`: Cancel, and closing the pop-up with the new token, close the form. */
export function NewToken({ onClose }: { onClose?: () => void }) {
  const admin = useIsAdmin()
  const cat = useMcpCatalogue()
  const defaults = useMcpDefaults()
  const create = useCreateMcpToken()
  const [name, setName] = useState('Claude Code')
  // null until the owner changes something: the token then gets the defaults' mix for this
  // person (read only when they can't be loaded).
  const [modes, setModes] = useState<McpModes | null>(null)
  const start = defaults.data?.preselect
  const [expiry, setExpiry] = useState<McpExpiry>(null)
  const [token, setToken] = useState<string | null>(null)
  const url = mcpUrl(cat.data?.mcp_url)

  return (
    <div className="max-w-2xl">
      <h2 className="mb-2 text-heading">New MCP token</h2>
      <p className="mb-5 text-sm text-muted">
        One token per client, so each can be revoked on its own.
      </p>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          const picked = modes ?? (start?.modes as McpModes | undefined)
          const access =
            picked && cat.data ? accessOf(picked, cat.data) : { scope: 'read' as const }
          create.mutate(
            { name: name.trim(), ...access, expires_in_days: expiry },
            {
              onSuccess: (t) => setToken(t.token),
              onError: (err) => toast.error(errorText(err)),
            },
          )
        }}
      >
        <div>
          <Label htmlFor="mcp-name" className="mb-1.5">
            Name
          </Label>
          <Input
            id="mcp-name"
            required
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div>
          <p className="mb-1.5 text-sm font-medium">Permissions</p>
          <WithCatalogue>
            {(c) => (
              <ToolPermissions
                catalogue={c}
                modes={modes ?? (start?.modes as McpModes | undefined) ?? presetModes(c, 'read')}
                onChange={setModes}
                member={!admin}
              />
            )}
          </WithCatalogue>
        </div>
        <div>
          <Label htmlFor="mcp-expiry" className="mb-1.5">
            Expires
          </Label>
          <Select
            id="mcp-expiry"
            value={expiry === null ? '' : String(expiry)}
            onValueChange={(v) => setExpiry(v ? (Number(v) as McpExpiry) : null)}
          >
            {EXPIRY.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex gap-2">
          <Button type="submit" disabled={create.isPending || !name.trim()}>
            Create token
          </Button>
          {onClose && (
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
          )}
        </div>
      </form>

      {/* Shown once: closing the pop-up forgets the token. */}
      <Dialog
        open={token !== null}
        onOpenChange={(open) => {
          if (open) return
          setToken(null)
          onClose?.()
        }}
      >
        {token && <TokenCreated token={token} url={url} />}
      </Dialog>
    </div>
  )
}

function TokenCreated({ token, url }: { token: string; url: string }) {
  return (
    <DialogFrame
      className="max-w-2xl"
      title="Token created"
      footer={
        <DialogClose asChild>
          <Button>Done</Button>
        </DialogClose>
      }
    >
      <DialogDescription className="mt-0 mb-4">
        Copy it now: it is never shown again. Use a one-click button, or the command below. (Most
        clients can sign in instead, with no token: see Connect a client.)
      </DialogDescription>
      <div className="space-y-4">
        <div>
          <p className="mb-1.5 text-sm font-medium">One-click install</p>
          <div className="flex flex-wrap gap-2">
            <Button asChild variant="secondary" size="sm">
              <a href={cursorInstallUrl(url, token)}>Add to Cursor</a>
            </Button>
            <Button asChild variant="secondary" size="sm">
              <a href={vscodeInstallUrl(url, token)}>Add to VS Code</a>
            </Button>
          </div>
          <p className="mt-1.5 text-xs text-muted">
            Opens the editor and adds SecFlash with this token, for every project. Other clients:
            use the command or token below.
          </p>
        </div>
        <CodeBlock text={claudeCodeCommand(url, token)} />
        <div>
          <p className="mb-1.5 text-sm text-muted">
            For any other MCP client, add an HTTP MCP server at{' '}
            <code className="rounded-sm bg-raised px-1.5 py-0.5 font-mono text-xs">{url}</code> with
            an{' '}
            <code className="rounded-sm bg-raised px-1.5 py-0.5 font-mono text-xs">
              Authorization: Bearer
            </code>{' '}
            header set to this token:
          </p>
          <CodeBlock text={token} />
        </div>
        <AddressNote url={url} />
      </div>
    </DialogFrame>
  )
}
