// React Query hooks for the MCP page and its token list: the tool catalogue (each tool's group, note and the presets'
// modes), the token list, create (token shown once), set each tool to Allow / Ask first / Block for
// a token (and, for an admin, its danger-zone switches with their expiry), revoke, the defaults new
// connections and tokens start from (MCP → Defaults; admins change them), the Approvals list (Ask
// first calls waiting for a person) with approve and deny, confirming an app approved over MCP,
// and the OAuth consent page. Uses: @tanstack/react-query, src/api/client.ts.
// Used by: McpTab, McpPage, Approvals, Defaults, McpAuthorizePage, ToolPermissions, DangerZone,
// ConnectClients.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

/** read: reads Allow, the rest Block; careful: reads Allow, the rest Ask first; full: all Allow;
 * checks: only check_file, check_package and check_packages; custom: the token's own map. */
export type McpScope = 'read' | 'careful' | 'full' | 'checks' | 'custom'
/** allow: runs right away; ask: waits for a person's OK in SecFlash; block: never. */
export type McpMode = 'allow' | 'ask' | 'block'
export type McpModes = Record<string, McpMode>
export type McpCatalogue = components['schemas']['CatalogueOut']
/** A prompt chain for the person's own agent (the pen-test chain), its roles in run order. */
export type McpChain = components['schemas']['AgentChainOut']
export type McpApproval = components['schemas']['ApprovalOut']
export type McpDefaults = components['schemas']['DefaultsOut']
/** What a token may do, as the API takes it: a preset, or custom with every tool's mode. */
export type McpAccess = { scope: McpScope; modes?: McpModes | null }
/** A danger-zone switch: manage apps and servers, start attack-style checks, set keys. */
export type McpDangerId = components['schemas']['DangerOut']['id']
/** A token's danger-zone switches as an admin saves them (left out: unchanged), and the days
 * until the token then expires (left out: the date it has stays). */
export type McpDangerChange = { danger?: McpDangerId[]; expires_in_days?: number }

export const useMcpTokens = () =>
  useQuery({ queryKey: ['mcp-tokens'], queryFn: () => call(api.GET('/api/mcp-tokens')) })

export const useMcpCatalogue = () =>
  useQuery({
    queryKey: ['mcp-catalogue'],
    queryFn: () => call(api.GET('/api/mcp-tokens/catalogue')),
    staleTime: Infinity,
  })

function useRefresh() {
  const qc = useQueryClient()
  return () => void qc.invalidateQueries({ queryKey: ['mcp-tokens'] })
}

/** Days until a new token stops working; null keeps it until revoked. */
export type McpExpiry = 30 | 90 | 365 | null

export function useCreateMcpToken() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (body: McpAccess & { name: string; expires_in_days?: McpExpiry }) =>
      call(api.POST('/api/mcp-tokens', { body })),
    onSuccess: refresh,
  })
}

export function useSetMcpAccess() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: ({ id, ...body }: McpAccess & McpDangerChange & { id: number }) =>
      call(
        api.PATCH('/api/mcp-tokens/{token_id}', {
          params: { path: { token_id: id } },
          body,
        }),
      ),
    onSuccess: refresh,
  })
}

export function useRevokeMcpToken() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.DELETE('/api/mcp-tokens/{token_id}', { params: { path: { token_id: id } } })),
    onSuccess: refresh,
  })
}

// The defaults new connections and tokens start from. `preselect` is the person's own starting
// mix (a member's has the admin-only tools blocked).
export const useMcpDefaults = () =>
  useQuery({
    queryKey: ['mcp-defaults'],
    queryFn: () => call(api.GET('/api/mcp-tokens/defaults')),
  })

export function useSetMcpDefaults() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: McpAccess) => call(api.PUT('/api/mcp-tokens/defaults', { body })),
    onSuccess: (out) => qc.setQueryData(['mcp-defaults'], out),
  })
}

// Approvals: Ask first calls waiting for a person, and the recent answered ones. Polled so a new
// request shows up while the page is open. Admins only (`enabled` false for a member).
export const useMcpApprovals = (enabled = true) =>
  useQuery({
    queryKey: ['mcp-approvals'],
    queryFn: () => call(api.GET('/api/mcp-approvals')),
    refetchInterval: 15_000,
    enabled,
  })

export function useAnswerApproval() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, approve }: { id: number; approve: boolean }) =>
      approve
        ? call(
            api.POST('/api/mcp-approvals/{approval_id}/approve', {
              params: { path: { approval_id: id } },
            }),
          )
        : call(
            api.POST('/api/mcp-approvals/{approval_id}/deny', {
              params: { path: { approval_id: id } },
            }),
          ),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['mcp-approvals'] })
      void qc.invalidateQueries({ queryKey: ['alerts'] })
    },
  })
}

/** An admin confirms an app a danger-zone token approved over MCP (it leaves the list). */
export function useConfirmMcpApp() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (appId: number) =>
      call(
        api.POST('/api/mcp-approvals/apps/{app_id}/confirm', {
          params: { path: { app_id: appId } },
        }),
      ),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['mcp-approvals'] }),
  })
}

// The OAuth consent page (/mcp/authorize): who asks to connect, then approve or deny. Both
// answers return the address to send the browser to (the client's callback).
export const useOAuthRequest = (id: string) =>
  useQuery({
    queryKey: ['mcp-oauth', id],
    queryFn: () =>
      call(
        api.GET('/api/mcp-oauth/requests/{request_id}', { params: { path: { request_id: id } } }),
      ),
    enabled: !!id,
  })

export function useAnswerOAuth(id: string) {
  return useMutation({
    mutationFn: (answer: ({ approve: true } & McpAccess) | { approve: false }) =>
      answer.approve
        ? call(
            api.POST('/api/mcp-oauth/requests/{request_id}/approve', {
              params: { path: { request_id: id } },
              body: { scope: answer.scope, modes: answer.modes ?? null },
            }),
          )
        : call(
            api.POST('/api/mcp-oauth/requests/{request_id}/deny', {
              params: { path: { request_id: id } },
            }),
          ),
  })
}
