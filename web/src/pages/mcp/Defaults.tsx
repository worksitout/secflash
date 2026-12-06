// Defaults (MCP → Defaults): the permission mix new connections and tokens start from, each tool
// Allow / Ask first / Block, from the Read only, Careful and Full access presets or a custom mix.
// The new-token dialog and the OAuth consent page preselect it; existing tokens keep theirs. Read
// only until an admin changes it; a member sees it locked ("Admins only") and their own new tokens
// start without the admin-only tools. Below, the reference table of what each preset does.
// Uses: hooks-mcp (useMcpDefaults, useSetMcpDefaults, useMcpCatalogue), AdminOnly (AdminFieldset,
// useIsAdmin), ToolPermissions, ToolTable, ui/card, ui/button, sonner.
// Used by: McpPage.
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type McpCatalogue,
  type McpDefaults,
  type McpModes,
  useMcpCatalogue,
  useMcpDefaults,
  useSetMcpDefaults,
} from '@/api/hooks-mcp'
import { AdminFieldset, useIsAdmin } from '@/components/AdminOnly'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'
import { ToolPermissions, accessOf, presetModes, scopeOf } from './ToolPermissions'
import { ToolTable } from './ToolTable'

function Editor({ catalogue, saved }: { catalogue: McpCatalogue; saved: McpDefaults }) {
  const admin = useIsAdmin()
  const save = useSetMcpDefaults()
  const [modes, setModes] = useState<McpModes>(() => ({ ...saved.modes }) as McpModes)
  const changed =
    JSON.stringify(accessOf(modes, catalogue)) !==
    JSON.stringify(accessOf(saved.modes as McpModes, catalogue))
  const isRead = scopeOf(modes, catalogue) === 'read'

  const send = (next: McpModes, done: string) =>
    save.mutate(accessOf(next, catalogue), {
      onSuccess: (out) => {
        setModes({ ...out.modes } as McpModes)
        toast.success(done)
      },
      onError: (err) => toast.error(errorText(err)),
    })

  return (
    <AdminFieldset>
      <div className="space-y-5">
        <ToolPermissions catalogue={catalogue} modes={modes} onChange={setModes} />
        {admin ? (
          <div className="flex items-center gap-2">
            <Button
              disabled={save.isPending || !changed}
              onClick={() => send(modes, 'Defaults saved')}
            >
              Save defaults
            </Button>
            <Button
              variant="ghost"
              disabled={save.isPending || (isRead && saved.scope === 'read')}
              onClick={() => send(presetModes(catalogue, 'read'), 'Defaults back to read only')}
            >
              Back to read only
            </Button>
            <span className="text-xs text-muted">Now: {saved.summary}.</span>
          </div>
        ) : (
          <p className="text-xs text-muted">
            Now: {saved.summary}. Your own new tokens start from this, without the tools only an
            admin&apos;s token runs.
          </p>
        )}
      </div>
    </AdminFieldset>
  )
}

export function Defaults() {
  const catalogue = useMcpCatalogue()
  const defaults = useMcpDefaults()
  const ready = catalogue.data && defaults.data
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Defaults for new connections</CardTitle>
          <span className="text-xs text-muted">
            What a new token or a new sign-in starts from. You can still change it there, and
            existing connections keep theirs.
          </span>
        </CardHeader>
        <CardBody>
          {(catalogue.isLoading || defaults.isLoading) && <CardSkeleton lines={6} />}
          {!catalogue.isLoading && !defaults.isLoading && !ready && (
            <p className="text-sm text-muted">
              {errorText(catalogue.error ?? defaults.error, 'Could not load the defaults')}. New
              connections start read only.
            </p>
          )}
          {ready && (
            // Keyed by what is saved, so the editor starts again from it after a save elsewhere.
            <Editor
              key={JSON.stringify(defaults.data.modes)}
              catalogue={catalogue.data}
              saved={defaults.data}
            />
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>What the assistant can do</CardTitle>
          <span className="text-xs text-muted">
            What each preset does; set a connection&apos;s own mix in its Permissions.
          </span>
        </CardHeader>
        <CardBody className="p-0 pb-2">
          <ToolTable />
        </CardBody>
      </Card>
    </div>
  )
}
