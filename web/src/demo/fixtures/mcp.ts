// MCP: the connections Harbor Goods made (one with danger-zone switches on and an expiry), the
// defaults and one call waiting for approval. Tokens show only their masked prefix, as the API does.
// The Agent prompts page gets the catalogue's chains (the pen-test steps and check as you write).
// Uses: api/schema, demo/fixtures (mcp-catalogue, time). Used by: demo/routes.
import type { components } from '@/api/schema'
import { CATALOGUE } from './mcp-catalogue'
import { ago, ahead, daysAgo } from './time'

type Schemas = components['schemas']

const token = (
  id: number,
  name: string,
  scope: Schemas['TokenOut']['scope'],
  days: number,
  usedHours: number | null,
  extra: Partial<Schemas['TokenOut']> = {},
): Schemas['TokenOut'] => ({
  id,
  name,
  prefix: `sf_demo${id}`,
  scope,
  modes: {},
  tools: [],
  created_at: daysAgo(days),
  last_used_at: usedHours === null ? null : ago(usedHours),
  revoked_at: null,
  expires_at: null,
  oauth_client_id: null,
  refresh_expires_at: null,
  created_by: 1,
  created_by_name: 'User 1',
  created_by_admin: true,
  capped: [],
  danger: [],
  danger_block: '',
  ...extra,
})

export const MCP_TOKENS: Schemas['TokenOut'][] = [
  token(1, 'Claude Code', 'careful', 5, 26),
  token(4, 'Staging agent', 'careful', 9, 3, {
    danger: ['manage', 'secrets'],
    expires_at: ahead(21 * 24),
  }),
  token(2, 'CI read-only', 'read', 62, 4, { expires_at: ahead(28 * 24) }),
  token(3, 'Laptop (Cursor)', 'read', 31, 190, {
    created_by: 2,
    created_by_name: 'User 2',
    created_by_admin: false,
  }),
]

export const MCP_DEFAULTS: Schemas['DefaultsOut'] = {
  scope: 'read',
  modes: {},
  summary: 'Read only',
  preselect: { scope: 'read', modes: {} },
}

const approval = (
  id: number,
  tool: string,
  tool_label: string,
  note: string,
  hours: number,
  status: Schemas['ApprovalOut']['status'],
  args: Record<string, unknown>,
): Schemas['ApprovalOut'] => ({
  id,
  token_id: 1,
  token_name: 'Claude Code',
  tool,
  tool_label,
  group: 'scan',
  note,
  arguments: args,
  status,
  created_at: ago(hours),
  expires_at: ahead(23),
  decided_at: status === 'pending' ? null : ago(hours - 0.2),
  error: null,
  result_preview: status === 'done' ? 'Re-check started.' : null,
})

export const MCP_APPROVALS: Schemas['ApprovalsOut'] = {
  pending: [
    approval(
      12,
      'run_scan',
      'Start reports and re-checks',
      'Re-check after updating next',
      2,
      'pending',
      {
        app_id: 1,
        finding_id: 1050,
      },
    ),
  ],
  recent: [
    approval(
      11,
      'run_scan',
      'Start reports and re-checks',
      'Re-check the CSP header',
      26.1,
      'done',
      {
        app_id: 1,
        finding_id: 1001,
      },
    ),
  ],
  mcp_approved_apps: [
    {
      id: 9,
      name: 'Harbor Goods staging',
      url: 'https://staging.harborgoods.example',
      token_name: 'Staging agent',
      approved_at: ago(5),
    },
  ],
}

export const MCP_SIGN_IN: Schemas['SignInRequest'] = {
  client_name: 'Claude Code',
  client_uri: null,
  redirect_uri: 'http://127.0.0.1:33418/callback',
  redirect_host: '127.0.0.1',
  wants_full: false,
  expires_at: ahead(0.2),
}

export const DEVICE_SIGN_IN: Schemas['DeviceRequestOut'] = {
  client: 'vscode',
  client_label: 'VS Code',
  name: 'studio-laptop',
  created_at: ago(0.02),
  expires_at: ahead(0.15),
  ip: '203.0.113.24',
  access: 'Editor and installs',
  access_text:
    "Only the file and package checks run, for the editor add-on and your agent's hooks.",
}

/** The json block under a prompt's Hand-over heading. */
const handover = (text: string) =>
  (text.split(/^## Hand-over$/m)[1] ?? '').match(/```json\n([\s\S]*?)\n```/)?.[1] ?? ''

export const AGENT_PROMPTS: Schemas['AgentPromptsOut'] = {
  groups: [
    { id: 'pentest', label: 'Pen-test chain' },
    { id: 'write', label: 'Check as you write' },
  ],
  prompts: CATALOGUE.chains.flatMap((chain) =>
    chain.roles.map((r) => {
      const pentest = chain.id === 'pentest'
      return {
        id: r.id,
        title: pentest ? r.title : 'Check as you write, any stack',
        group: pentest ? 'pentest' : 'write',
        step: pentest ? r.step : null,
        job: r.job,
        hands_on: r.hands_on,
        needs_secflash: pentest,
        tags: pentest
          ? ['target:web', 'target:api', 'access:none', 'push:look']
          : ['target:code', 'access:source', 'push:look'],
        tasks: [],
        needs: [],
        handover_example: handover(r.text),
        setup: chain.setup.map((b) => b.file),
        file: '',
        text: r.text,
      }
    }),
  ),
}

export { CATALOGUE }
