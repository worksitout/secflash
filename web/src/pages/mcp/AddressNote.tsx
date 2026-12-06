// AddressNote: one calm line under an MCP address that is only reachable from this computer or the
// local network, or is plain http: who can use it, and what claude.ai and the Claude app need.
// Shows nothing for a public https address. Uses: lib/mcpAddress, lucide-react.
// Used by: ConnectClients, McpTab (token created).
import { Info } from 'lucide-react'
import { addressNote } from '@/lib/mcpAddress'

export function AddressNote({ url }: { url: string }) {
  const note = addressNote(url)
  if (!note) return null
  return (
    <p className="flex items-start gap-2 text-sm text-muted">
      <Info className="mt-0.5 size-4 shrink-0" aria-hidden />
      <span>{note}</span>
    </p>
  )
}
