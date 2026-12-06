// ConnectBlock (MCP, the Connect group of its second sidebar): one of three parts, in this order:
// Connect a client (ConnectClients, a guide per client), Copy prompt for agent (the prompt an AI
// agent adds SecFlash with, in a version for the agent picked above it: the same ?client= as Connect
// a client; the prompt chains have their own entry, Agent prompts) and Tokens
// (Create a token opens the NewToken form above the list of tokens and OAuth sign-ins, McpTab,
// with their state, last use, permissions, danger zone and Revoke). The open part (?part=) and the
// open form (?new=1) are in the URL, held by McpPage, so a link opens them.
// Uses: ConnectClients (CLIENTS), NewToken, settings/McpTab, lib/mcpConnect, hooks-mcp
// (useMcpCatalogue for the address), CodeBlock, Logo, lib/utils. Used by: McpPage.
import { useMcpCatalogue } from '@/api/hooks-mcp'
import { CodeBlock } from '@/components/CodeBlock'
import { Logo } from '@/components/Logo'
import {
  agentPrompt,
  isPromptClient,
  mcpUrl,
  PROMPT_CLIENTS,
  type PromptClient,
} from '@/lib/mcpConnect'
import { cn } from '@/lib/utils'
import { CLIENTS, type ClientId, ConnectClients } from '@/pages/mcp/ConnectClients'
import { NewToken } from '@/pages/mcp/NewToken'
import { McpTab } from '@/pages/settings/McpTab'

export const PARTS = [
  { id: 'client', title: 'Connect a client' },
  { id: 'prompt', title: 'Copy prompt for agent' },
  { id: 'token', title: 'Tokens' },
] as const
export type PartId = (typeof PARTS)[number]['id']

export const isPart = (id: string | null): id is PartId => PARTS.some((p) => p.id === id)

/** The client list's name, with "Other agent" for any other MCP client. */
function promptClientName(id: PromptClient): string {
  return id === 'other' ? 'Other agent' : (CLIENTS.find((c) => c.id === id)?.name ?? id)
}

function AgentPrompt({ client, onClient }: { client: ClientId; onClient: (id: ClientId) => void }) {
  const catalogue = useMcpCatalogue()
  // A client with no agent to paste into (Claude app, Windsurf, CI) gets Claude Code's version.
  const picked: PromptClient = isPromptClient(client) ? client : 'claude-code'
  return (
    <div className="max-w-4xl">
      <h2 className="mb-2 text-heading">A prompt for your agent</h2>
      <p className="mb-5 text-sm text-muted">
        Paste this into your coding agent. It adds SecFlash for every project and tells you how to
        sign in.
      </p>
      <div role="radiogroup" aria-label="Your agent" className="mb-4 flex flex-wrap gap-2">
        {PROMPT_CLIENTS.map((id) => {
          const on = id === picked
          const name = promptClientName(id)
          return (
            <button
              key={id}
              type="button"
              role="radio"
              aria-checked={on}
              onClick={() => onClient(id)}
              className={cn(
                'flex h-9 cursor-pointer items-center gap-2 rounded-md border border-line px-3 text-sm font-medium transition-colors',
                on ? 'state-on' : 'text-fg hover:bg-active-hover active:bg-active-press',
              )}
            >
              <Logo name={id === 'other' ? 'Other clients' : name} kind="client" size="sm" />
              {name}
            </button>
          )
        })}
      </div>
      <CodeBlock surface="card" text={agentPrompt(mcpUrl(catalogue.data?.mcp_url), picked)} />
    </div>
  )
}

export function ConnectBlock({
  part,
  client,
  onClient,
  creating,
  onCreating,
}: {
  part: PartId
  client: ClientId
  onClient: (id: ClientId) => void
  /** The Create a token form is open (Tokens). */
  creating: boolean
  onCreating: (open: boolean) => void
}) {
  if (part === 'prompt') return <AgentPrompt client={client} onClient={onClient} />
  if (part === 'token')
    return (
      <div className="space-y-8">
        {creating && <NewToken onClose={() => onCreating(false)} />}
        <McpTab onNew={creating ? null : () => onCreating(true)} />
      </div>
    )
  return <ConnectClients client={client} onClient={onClient} />
}
