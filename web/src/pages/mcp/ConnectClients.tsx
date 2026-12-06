// ConnectClients (MCP → Connect → Connect a client): instructions only. The clients are a row of
// buttons on top (with their logo where one exists), like the agent prompt's row; the chosen one (in the URL as ?client=, so a link opens it)
// reads top to bottom in three weights. First the numbered steps, where the step that holds the
// command, address or config is the lead: bigger words and the code in a card of its own. Then any
// note about the address. Last, apart and quieter, the other way: "Use a token instead", in a
// small card of its own; what Show reveals opens under the row at the full width. (The prompt for
// an AI agent is the block's second tab, in ConnectBlock.) Clients: Claude Code (the one-line sign-in command, user scope), the
// Claude app and claude.ai (a custom connector), Cursor and VS Code (one-click install links, or
// the global config file), Codex CLI (config.toml) and Gemini CLI (settings.json), both sign in
// with OAuth, Windsurf (a token), any other MCP client and CI (the GitHub Action).
// Uses: lib/mcpConnect, hooks-mcp (useMcpCatalogue for the address), AddressNote, Logo, ui/tabs,
// ui/card, ui/button, CodeBlock, lucide, react-router.
// Used by: ConnectBlock, McpPage (the client ids).
import { Info } from 'lucide-react'
import { type ReactNode, useId, useState } from 'react'
import { Link } from 'react-router'
import { useMcpCatalogue } from '@/api/hooks-mcp'
import { CodeBlock } from '@/components/CodeBlock'
import { Logo } from '@/components/Logo'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { AddressNote } from '@/pages/mcp/AddressNote'
import {
  ciWorkflow,
  claudeCodeCommand,
  codexAddCommand,
  codexConfig,
  codexTokenExport,
  cursorConfig,
  cursorInstallUrl,
  geminiConfig,
  mcpUrl,
  vscodeConfig,
  vscodeInstallUrl,
} from '@/lib/mcpConnect'

const TOKEN = '<token>'

export const CLIENTS = [
  { id: 'claude-code', name: 'Claude Code' },
  { id: 'claude-app', name: 'Claude app' },
  { id: 'cursor', name: 'Cursor' },
  { id: 'vscode', name: 'VS Code' },
  { id: 'codex', name: 'Codex CLI' },
  { id: 'gemini', name: 'Gemini CLI' },
  { id: 'windsurf', name: 'Windsurf' },
  { id: 'other', name: 'Other clients' },
  { id: 'ci', name: 'CI' },
] as const
export type ClientId = (typeof CLIENTS)[number]['id']

export const isClient = (id: string | null): id is ClientId => CLIENTS.some((c) => c.id === id)

interface Step {
  text: ReactNode
  /** The thing to copy or press. A step with one is the lead: it stands out from the rest. */
  lead?: ReactNode
}

/** The steps, numbered. The lead step has bigger words and its code in a card of its own. */
function Steps({ steps }: { steps: Step[] }) {
  return (
    <ol className="space-y-5">
      {steps.map((s, i) => (
        <li key={i} className="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-4">
          <span
            aria-hidden
            className="grid size-7 place-items-center rounded-full border border-line bg-raised font-mono text-table font-medium"
          >
            {i + 1}
          </span>
          <div className="min-w-0">
            <p className={s.lead ? 'pt-0.5 text-title font-medium' : 'pt-1 text-body'}>{s.text}</p>
            {s.lead && <Card className="mt-3 space-y-3 p-4">{s.lead}</Card>}
          </div>
        </li>
      ))}
    </ol>
  )
}

/** Another way: a title, one sentence and the words on the button that shows its code. */
interface Way {
  title: string
  text: string
  /** The thing it shows, as in "Show the token version" and "Hide the token version". */
  what: string
  code: string
}

/** "Use a token instead": hidden until asked for, so the sign-in stays the obvious way. */
const tokenInstead = (code: string): Way => ({
  title: 'Use a token instead',
  text: "For CI, scripts and clients that can't sign in. Make the token in the Tokens tab; it is shown once.",
  what: 'the token version',
  code,
})

/** The other ways, two to a row, each in a small card of its own: title, a short sentence and a
 * Show button. What a button shows opens under the row at the full width, where the code has room. */
function OtherWays({ ways }: { ways: Way[] }) {
  const [open, setOpen] = useState<string[]>([])
  const id = useId()
  const shown = ways.filter((w) => open.includes(w.title))
  return (
    <div className="mt-10 border-t border-line pt-6">
      <h3 className="mb-4 font-sans text-meta font-medium tracking-wide text-muted uppercase">
        Other ways
      </h3>
      <div className="grid grid-cols-2 gap-4">
        {ways.map((w, i) => {
          const isOpen = open.includes(w.title)
          return (
            <Card key={w.title} className="flex flex-col items-start p-4">
              <h4 className="font-sans text-body font-medium">{w.title}</h4>
              <p className="mt-1 mb-4 max-w-[44ch] text-table text-pretty text-muted">{w.text}</p>
              <Button
                variant="secondary"
                size="sm"
                className="mt-auto"
                aria-expanded={isOpen}
                aria-controls={`${id}-${i}`}
                onClick={() =>
                  setOpen(isOpen ? open.filter((t) => t !== w.title) : [...open, w.title])
                }
              >
                {isOpen ? 'Hide' : 'Show'} {w.what}
              </Button>
            </Card>
          )
        })}
      </div>
      {ways.map((w, i) => (
        <section
          key={w.title}
          id={`${id}-${i}`}
          hidden={!open.includes(w.title)}
          aria-label={w.title}
          className="mt-4 space-y-2"
        >
          {shown.length > 1 && <p className="text-table font-medium">{w.title}</p>}
          <CodeBlock text={w.code} />
        </section>
      ))}
    </div>
  )
}

/** One client's page: the steps, then notes about the address, then the other ways, apart. */
function Guide({ steps, notes, others }: { steps: Step[]; notes?: ReactNode; others?: Way[] }) {
  return (
    <>
      <Steps steps={steps} />
      {notes && <div className="mt-6 space-y-2 pl-11">{notes}</div>}
      {others && <OtherWays ways={others} />}
    </>
  )
}

const SIGN_IN =
  'log in to SecFlash and choose what it may do with each tool (it starts from the Defaults)'

function Panel({ id, url }: { id: ClientId; url: string }) {
  const here = `${window.location.origin}/api/mcp`
  const address = <AddressNote url={url} />
  switch (id) {
    case 'claude-code':
      return (
        <Guide
          steps={[
            {
              text: 'Run this once in a terminal.',
              lead: (
                <>
                  <CodeBlock text={claudeCodeCommand(url)} />
                  <p className="text-table text-muted">
                    <span className="font-mono">--scope user</span> adds SecFlash for every folder,
                    not just this one.
                  </p>
                </>
              ),
            },
            {
              text: `In Claude Code, run /mcp and pick secflash (or run claude mcp login secflash). Your browser opens: ${SIGN_IN}. No token to copy.`,
            },
          ]}
          notes={
            <>
              {address}
              {url !== here && (
                <p className="text-table text-muted">
                  You are viewing SecFlash at {window.location.origin}, but it is set up to sign in
                  at <span className="font-mono">{url}</span> (SECFLASH_BASE_URL), so the commands
                  use that address. A token works at either.
                </p>
              )}
            </>
          }
          others={[tokenInstead(claudeCodeCommand(url, TOKEN))]}
        />
      )
    case 'claude-app':
      return (
        <Guide
          steps={[
            {
              text: 'In the Claude app or claude.ai, open Settings → Connectors → Add custom connector. Name it SecFlash and paste this address.',
              lead: <CodeBlock text={url} />,
            },
            {
              text: `Press Connect: SecFlash opens in your browser. ${SIGN_IN[0].toUpperCase()}${SIGN_IN.slice(1)}, and approve.`,
            },
          ]}
          notes={
            <>
              <p className="text-table text-muted">
                Claude connects from the internet, so this needs a public HTTPS address (your
                domain).
              </p>
              {address}
            </>
          }
        />
      )
    case 'cursor':
      return (
        <Guide
          steps={[
            {
              text: 'Press Add to Cursor, or add this to ~/.cursor/mcp.json (the global file, for every project).',
              lead: (
                <>
                  <Button asChild size="sm">
                    <a href={cursorInstallUrl(url)}>Add to Cursor</a>
                  </Button>
                  <CodeBlock text={cursorConfig(url)} />
                </>
              ),
            },
            { text: `Cursor asks you to sign in the first time it connects: ${SIGN_IN}.` },
          ]}
          notes={address}
          others={[tokenInstead(cursorConfig(url, TOKEN))]}
        />
      )
    case 'vscode':
      return (
        <Guide
          steps={[
            {
              text: 'Press Add to VS Code, or run MCP: Open User Configuration and add this (for every workspace).',
              lead: (
                <>
                  <Button asChild size="sm">
                    <a href={vscodeInstallUrl(url)}>Add to VS Code</a>
                  </Button>
                  <CodeBlock text={vscodeConfig(url)} />
                </>
              ),
            },
            {
              text: `VS Code asks you to sign in the first time it starts the server: ${SIGN_IN}.`,
            },
          ]}
          notes={address}
          others={[tokenInstead(vscodeConfig(url, TOKEN))]}
        />
      )
    case 'codex':
      return (
        <Guide
          steps={[
            {
              text: 'Run this once in a terminal, or add the same entry to ~/.codex/config.toml.',
              lead: (
                <>
                  <CodeBlock text={codexAddCommand(url)} />
                  <CodeBlock text={codexConfig(url)} />
                </>
              ),
            },
            {
              text: `Run codex mcp login secflash. Your browser opens: ${SIGN_IN}. No token to copy.`,
            },
          ]}
          notes={address}
          others={[
            tokenInstead(
              `${codexConfig(url, TOKEN)}\n\n# in the shell Codex starts from:\n${codexTokenExport(TOKEN)}`,
            ),
          ]}
        />
      )
    case 'gemini':
      return (
        <Guide
          steps={[
            {
              text: 'Add this to ~/.gemini/settings.json (the user file, for every project).',
              lead: <CodeBlock text={geminiConfig(url)} />,
            },
            {
              text: `In Gemini CLI, run /mcp auth secflash. Your browser opens: ${SIGN_IN}. No token to copy.`,
            },
          ]}
          notes={address}
          others={[tokenInstead(geminiConfig(url, TOKEN))]}
        />
      )
    case 'windsurf':
      return (
        <Guide
          steps={[
            { text: 'Make a token in the Tokens tab (it is shown once).' },
            {
              text: 'Add this to ~/.codeium/windsurf/mcp_config.json, with your token in place of <token>.',
              lead: (
                <CodeBlock
                  text={JSON.stringify(
                    {
                      mcpServers: {
                        secflash: {
                          serverUrl: url,
                          headers: { Authorization: `Bearer ${TOKEN}` },
                        },
                      },
                    },
                    null,
                    2,
                  )}
                />
              ),
            },
          ]}
          notes={address}
        />
      )
    case 'other':
      return (
        <Guide
          steps={[
            {
              text: 'Add a remote HTTP (streamable) MCP server at this address.',
              lead: <CodeBlock text={url} />,
            },
            {
              text: `Clients with OAuth sign-in find it by themselves: ${SIGN_IN}. Others send the header Authorization: Bearer <token> with every request (make a token in the Tokens tab).`,
            },
          ]}
          notes={address}
        />
      )
    case 'ci':
      return (
        <Guide
          steps={[
            {
              text: 'Make a token in the Tokens tab and set run_scan to Allow in its Permissions (Ask first makes the build wait for your OK in Approvals).',
            },
            { text: 'Save it as the repository secret SECFLASH_TOKEN.' },
            {
              text: 'Add this workflow. It re-checks the app after each deploy and fails the build on new issues.',
              lead: <CodeBlock text={ciWorkflow(url)} />,
            },
          ]}
          notes={
            <>
              <p className="flex items-start gap-2 text-table text-muted">
                <Info className="mt-0.5 size-4 shrink-0" aria-hidden />
                <span>
                  GitHub&apos;s runners must reach this SecFlash, so it needs a public address.
                  Attack-style checks never run this way. Exit codes and the{' '}
                  <code className="font-mono text-meta">docker run</code> form are in the{' '}
                  <Link to="/docs/mcp#run-from-ci">docs</Link>.
                </span>
              </p>
              {address}
            </>
          }
        />
      )
  }
}

export function ConnectClients({
  client,
  onClient,
}: {
  client: ClientId
  onClient: (id: ClientId) => void
}) {
  const catalogue = useMcpCatalogue()
  const url = mcpUrl(catalogue.data?.mcp_url)
  return (
    <Tabs value={client} onValueChange={(v) => isClient(v) && onClient(v)} className="max-w-4xl">
      <TabsList aria-label="Client" className="mb-6 flex-wrap gap-2 border-b-0 pb-0">
        {CLIENTS.map((c) => (
          <TabsTrigger
            key={c.id}
            value={c.id}
            className="flex h-9 items-center gap-2 border border-line px-3 text-fg"
          >
            <Logo name={c.name} kind={c.id === 'ci' ? 'repo' : 'client'} size="sm" />
            {c.name}
          </TabsTrigger>
        ))}
      </TabsList>
      {CLIENTS.map((c) => (
        <TabsContent key={c.id} value={c.id} className="max-w-3xl">
          <h2 className="mb-5 text-heading">Connect {c.name === 'CI' ? 'your CI' : c.name}</h2>
          <Panel id={c.id} url={url} />
        </TabsContent>
      ))}
    </Tabs>
  )
}
