// React Query hook for the Agent prompts page: every prompt this install serves over MCP, with its
// group, step, tags, tasks, tools, hand-over example and served text (GET /api/agent-prompts).
// Uses: @tanstack/react-query, src/api/client.ts. Used by: pages/prompts.
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type AgentPrompts = components['schemas']['AgentPromptsOut']
export type AgentPrompt = components['schemas']['AgentPromptOut']
export type PromptGroup = components['schemas']['PromptGroupOut']

export const useAgentPrompts = () =>
  useQuery({
    queryKey: ['agent-prompts'],
    queryFn: () => call(api.GET('/api/agent-prompts')),
    staleTime: Infinity,
  })
