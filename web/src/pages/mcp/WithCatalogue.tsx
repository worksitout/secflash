// WithCatalogue: loads the MCP tool catalogue, then shows what needs it; a failed load says so.
// Uses: hooks-mcp (useMcpCatalogue), skeletons, lib/utils.
// Used by: McpTab (Permissions pop-up), NewToken (the form).
import type { ReactNode } from 'react'
import { type McpCatalogue, useMcpCatalogue } from '@/api/hooks-mcp'
import { CardSkeleton } from '@/components/skeletons'
import { errorText } from '@/lib/utils'

export function WithCatalogue({ children }: { children: (cat: McpCatalogue) => ReactNode }) {
  const cat = useMcpCatalogue()
  if (cat.isLoading) return <CardSkeleton lines={4} />
  if (!cat.data)
    return <p className="text-sm text-muted">{errorText(cat.error, 'Could not load the tools')}</p>
  return <>{children(cat.data)}</>
}
