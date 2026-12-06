// McpPage (Settings → MCP, /settings/mcp): the MCP connection, its places in a second sidebar
// (SectionNav). First the Connect group, ConnectBlock's three parts: Connect a client (the
// default), Copy prompt for agent, and Tokens (Create a token and the list of tokens and OAuth
// sign-ins, each one's Permissions setting every tool). Then Defaults (the mix new connections
// start from, admins change it, plus the reference table of what each preset does) and Approvals
// (Ask first calls waiting for an admin, with the count on the entry; admins only). The prompt
// chains live on Agent prompts under Resources. While something waits, a banner above the content
// says so. The place is in the URL (?tab=, ?part= for the Connect part, ?new=1 to open the Create
// a token form, ?client= for the client) so links work. Old addresses still land on the right
// place: ?tab=connections and #tokens open Tokens, #approvals, #connect and #defaults theirs,
// ?tab=prompts the Agent prompts page.
// Uses: PageHeader, SectionNav, Approvals, ConnectBlock, ConnectClients (client ids), Defaults,
// hooks (useMe), hooks-mcp (useMcpApprovals), WaitingBanner, react-router.
// Used by: pages/settings/SettingsPage (the MCP section).
import { Navigate, useLocation, useSearchParams } from 'react-router'
import { useMe } from '@/api/hooks'
import { useMcpApprovals } from '@/api/hooks-mcp'
import { PageHeader } from '@/components/PageHeader'
import { SIDE_WIDTH, SectionLayout, SectionNav } from '@/components/SectionNav'
import { Approvals } from '@/pages/mcp/Approvals'
import { ConnectBlock, PARTS, type PartId, isPart } from '@/pages/mcp/ConnectBlock'
import { type ClientId, isClient } from '@/pages/mcp/ConnectClients'
import { Defaults } from '@/pages/mcp/Defaults'
import { WaitingBanner } from '@/pages/mcp/WaitingBanner'

const TABS = ['connect', 'defaults', 'approvals'] as const
type Tab = (typeof TABS)[number]

/** Anchors from before the tabs, and what they open now (#tokens: Connect → Tokens). */
const ANCHORS: Record<string, Tab> = {
  approvals: 'approvals',
  tokens: 'connect',
  connect: 'connect',
  defaults: 'defaults',
}

const isTab = (v: string | null | undefined): v is Tab => TABS.includes(v as Tab)

export function McpPage() {
  const me = useMe()
  const admin = !!me.data?.is_admin
  const approvals = useMcpApprovals(admin)
  const waiting = admin ? (approvals.data?.pending.length ?? 0) : 0
  const [params, setParams] = useSearchParams()
  const { hash } = useLocation()

  const tabParam = params.get('tab')
  const anchor = hash.replace(/^#/, '')
  // The Connections tab is gone: its list is in Connect → Tokens.
  const oldTokens = tabParam === 'connections' || (!tabParam && anchor === 'tokens')
  const asked = tabParam ?? ANCHORS[anchor]
  const wanted: Tab = oldTokens ? 'connect' : isTab(asked) ? asked : 'connect'
  // Approvals are an admin's to answer; a member's link to them opens Connect.
  const tab: Tab = wanted === 'approvals' && !admin ? 'connect' : wanted
  const clientParam = params.get('client')
  const client: ClientId = isClient(clientParam) ? clientParam : 'claude-code'
  const partParam = params.get('part')
  const part: PartId = oldTokens ? 'token' : isPart(partParam) ? partParam : 'client'
  const creating = part === 'token' && params.get('new') === '1'

  // The prompt chains moved to their own page (Resources, Agent prompts).
  if (tabParam === 'prompts') return <Navigate to="/agent-prompts" replace />

  const go = (next: Tab, extra: Record<string, string> = {}) =>
    setParams(next === 'connect' && !Object.keys(extra).length ? {} : { tab: next, ...extra })
  const keepClient = (): Record<string, string> =>
    clientParam && client === clientParam ? { client } : {}

  // The sidebar's entries: the three parts of Connect, then the other places.
  const active = tab === 'connect' ? part : tab
  const pick = (id: string) => {
    if (isPart(id)) go('connect', { ...(id === 'client' ? {} : { part: id }), ...keepClient() })
    else if (isTab(id)) go(id)
  }

  return (
    <div className={SIDE_WIDTH}>
      <PageHeader title="MCP" />
      <SectionLayout
        compact
        nav={
          <SectionNav
            compact
            label="MCP"
            active={active}
            onPick={pick}
            groups={[
              { label: 'Connect', items: PARTS.map((p) => ({ id: p.id, label: p.title })) },
              {
                items: [
                  { id: 'defaults', label: 'Defaults' },
                  ...(admin
                    ? [
                        {
                          id: 'approvals',
                          label: 'Approvals',
                          count: waiting || undefined,
                          countLabel: 'waiting',
                        },
                      ]
                    : []),
                ],
              },
            ]}
          />
        }
      >
        {waiting > 0 && tab !== 'approvals' && (
          <WaitingBanner count={waiting} onOpen={() => go('approvals')} />
        )}
        {tab === 'connect' && (
          <ConnectBlock
            part={part}
            client={client}
            onClient={(c) => go('connect', { ...(part === 'client' ? {} : { part }), client: c })}
            creating={creating}
            onCreating={(open) =>
              go('connect', { part: 'token', ...(open ? { new: '1' } : {}), ...keepClient() })
            }
          />
        )}
        {tab === 'defaults' && <Defaults />}
        {tab === 'approvals' && admin && <Approvals />}
      </SectionLayout>
    </div>
  )
}
