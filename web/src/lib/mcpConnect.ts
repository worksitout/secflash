// What people paste or click to connect an MCP client to SecFlash: the Claude Code command (sign-in
// first, user scope so it works in every folder; a token header only as the fallback), the Cursor
// and VS Code one-click install links, a ready prompt for an AI agent, and the GitHub Actions
// workflow that runs a report from CI (the root action.yml). Formats follow each client's docs
// (code.claude.com/docs/en/mcp, cursor.com/docs/mcp/install-links,
// code.visualstudio.com/docs/copilot/guides/mcp-developer-guide, and for Codex CLI and Gemini CLI
// the two docs named at their functions below). Pure functions, no React.
// Also the MCP page's Tokens address, and the slash command that runs one of SecFlash's MCP prompts
// in Claude Code. Uses: nothing. Used by: ConnectClients, McpTab, commandItems, the Agent prompts page.

/** MCP → Connect → Tokens (the list), and the same with the Create a token form open. */
export const MCP_TOKENS = '/settings/mcp?tab=connect&part=token'
export const MCP_NEW_TOKEN = `${MCP_TOKENS}&new=1`

/** The name every config below gives SecFlash's MCP server in the client. */
export const MCP_SERVER_NAME = 'secflash'

/** Claude Code's slash command for one of SecFlash's MCP prompts, by its prompt name. */
export function mcpPromptCommand(prompt: string): string {
  return `/mcp__${MCP_SERVER_NAME}__${prompt}`
}

/** The address SecFlash itself is set to (SECFLASH_BASE_URL, from the API), else this page's. */
export function mcpUrl(serverUrl?: string | null): string {
  return serverUrl || `${window.location.origin}/api/mcp`
}

const bearer = (token: string) => `Authorization: Bearer ${token}`

/** Claude Code: user scope, so SecFlash is there in every folder. Without a token it signs in. */
export function claudeCodeCommand(url: string, token?: string): string {
  const cmd = `claude mcp add --transport http --scope user ${MCP_SERVER_NAME} ${url}`
  return token ? `${cmd} --header "${bearer(token)}"` : cmd
}

/** Cursor's install link (base64 JSON config). Without a token Cursor signs in with OAuth. */
export function cursorInstallUrl(url: string, token?: string): string {
  const config = token ? { url, headers: { Authorization: `Bearer ${token}` } } : { url }
  const b64 = btoa(JSON.stringify(config))
  return `cursor://anysphere.cursor-deeplink/mcp/install?name=${MCP_SERVER_NAME}&config=${encodeURIComponent(b64)}`
}

/** VS Code's install link (URL-encoded JSON). Without a token VS Code signs in with OAuth. */
export function vscodeInstallUrl(url: string, token?: string): string {
  const cfg = token
    ? { name: MCP_SERVER_NAME, type: 'http', url, headers: { Authorization: `Bearer ${token}` } }
    : { name: MCP_SERVER_NAME, type: 'http', url }
  return `vscode:mcp/install?${encodeURIComponent(JSON.stringify(cfg))}`
}

/** Cursor's ~/.cursor/mcp.json entry (the global file, for every project). */
export function cursorConfig(url: string, token?: string): string {
  const server = token ? { url, headers: { Authorization: `Bearer ${token}` } } : { url }
  return JSON.stringify({ mcpServers: { [MCP_SERVER_NAME]: server } }, null, 2)
}

/** VS Code's user mcp.json entry (MCP: Open User Configuration, for every workspace). */
export function vscodeConfig(url: string, token?: string): string {
  const server = token
    ? { type: 'http', url, headers: { Authorization: `Bearer ${token}` } }
    : { type: 'http', url }
  return JSON.stringify({ servers: { [MCP_SERVER_NAME]: server } }, null, 2)
}

/** The environment variable Codex's token version reads the bearer token from. */
export const CODEX_TOKEN_ENV = 'SECFLASH_TOKEN'

/**
 * Codex CLI's ~/.codex/config.toml entry ([mcp_servers.<name>], streamable HTTP; docs:
 * https://learn.chatgpt.com/docs/extend/mcp?surface=cli, checked 2026-12-01). Without a token
 * Codex signs in with `codex mcp login secflash`. With one, `bearer_token_env_var` names the
 * variable that holds it (Codex has no field for the token itself, so it never sits in the file).
 */
export function codexConfig(url: string, token?: string): string {
  const lines = [`[mcp_servers.${MCP_SERVER_NAME}]`, `url = "${url}"`]
  if (token) lines.push(`bearer_token_env_var = "${CODEX_TOKEN_ENV}"`)
  return lines.join('\n')
}

/** Codex's one-line add for the sign-in way (the same entry as codexConfig without a token). */
export function codexAddCommand(url: string): string {
  return `codex mcp add ${MCP_SERVER_NAME} --url ${url}`
}

/** Sets the variable the token version of codexConfig reads, in the shell Codex starts from. */
export function codexTokenExport(token: string): string {
  return `export ${CODEX_TOKEN_ENV}="${token}"`
}

/**
 * Gemini CLI's ~/.gemini/settings.json entry: `httpUrl` is the streamable HTTP transport (docs:
 * https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/tools/mcp-server.md,
 * checked 2026-12-01). Without a token Gemini CLI finds the OAuth sign-in itself (`/mcp auth
 * secflash` in the CLI).
 */
export function geminiConfig(url: string, token?: string): string {
  const server = token
    ? { httpUrl: url, headers: { Authorization: `Bearer ${token}` } }
    : { httpUrl: url }
  return JSON.stringify({ mcpServers: { [MCP_SERVER_NAME]: server } }, null, 2)
}

/** SecFlash's own address from its MCP address (…/api/mcp). */
export function secflashAddress(url: string): string {
  return url.replace(/\/+$/, '').replace(/\/api\/mcp$/, '')
}

/**
 * A GitHub Actions workflow that re-checks an app after the deploy workflow and once a week, and
 * fails on new critical issues. The token is a repository secret, never in the file.
 */
export function ciWorkflow(url: string, app = 'https://your-app.example'): string {
  return [
    'name: SecFlash',
    'on:',
    '  workflow_run:',
    '    workflows: ["Deploy"] # the name of your deploy workflow',
    '    types: [completed]',
    '    branches: [main]',
    '  schedule:',
    '    - cron: "0 6 * * 1" # Mondays 06:00 UTC',
    '  workflow_dispatch:',
    'jobs:',
    '  secflash:',
    "    if: github.event_name != 'workflow_run' || github.event.workflow_run.conclusion == 'success'",
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: worksitout/secflash@main',
    '        env:',
    '          SECFLASH_TOKEN: ${{ secrets.SECFLASH_TOKEN }}',
    '        with:',
    `          secflash-url: ${secflashAddress(url)}`,
    `          app: ${app}`,
    '          checks: headers,tls,email_dns',
    '          fail-on: critical',
    '          wait: 30m',
  ].join('\n')
}

/** The coding agents the agent prompt has its own version for; "other" is any other MCP client. */
export const PROMPT_CLIENTS = [
  'claude-code',
  'cursor',
  'vscode',
  'codex',
  'gemini',
  'other',
] as const
export type PromptClient = (typeof PROMPT_CLIENTS)[number]

export const isPromptClient = (id: string | null | undefined): id is PromptClient =>
  PROMPT_CLIENTS.includes(id as PromptClient)

const SIGNS_IN = 'My browser opens SecFlash, where I log in and choose which tools you may use.'

/** Where each agent adds SecFlash (user level), the line or entry to add, and how to sign in. */
function promptParts(url: string, client: PromptClient): [string, string | null, string] {
  const merge = 'Merge this entry into the file and keep any servers already there:'
  switch (client) {
    case 'cursor':
      return [
        `Add it to my global Cursor config, ~/.cursor/mcp.json, so it works in every project. ${merge}`,
        cursorConfig(url),
        'Then tell me how to sign in: Cursor asks the first time it connects to secflash.',
      ]
    case 'vscode':
      return [
        `Add it to my VS Code user MCP configuration (the file "MCP: Open User Configuration" opens), so it works in every workspace. ${merge}`,
        vscodeConfig(url),
        'Then tell me how to sign in: VS Code asks the first time it starts the secflash server.',
      ]
    case 'codex':
      return [
        'Add it to Codex for every project. Run:',
        codexAddCommand(url),
        `Then tell me how to sign in: run codex mcp login ${MCP_SERVER_NAME}.`,
      ]
    case 'gemini':
      return [
        `Add it to my user settings, ~/.gemini/settings.json, so it works in every project. ${merge}`,
        geminiConfig(url),
        `Then tell me how to sign in: in Gemini CLI, run /mcp auth ${MCP_SERVER_NAME}.`,
      ]
    case 'other':
      return [
        'Add it at user level, so it works in every project: a remote server with HTTP (streamable) transport, the name secflash and the address above.',
        null,
        'Then tell me how to sign in. If you support OAuth sign-in for MCP servers, connecting starts it. If you do not, tell me, and I will make a token in SecFlash.',
      ]
    default:
      return [
        'Add it at user level so it works in every project, not only this folder. Run:',
        claudeCodeCommand(url),
        `Then tell me how to sign in: in Claude Code, run /mcp and pick ${MCP_SERVER_NAME}, or run claude mcp login ${MCP_SERVER_NAME}.`,
      ]
  }
}

/** A short prompt to paste into an AI agent so it adds SecFlash itself: one paragraph per step,
 * the command or config entry on lines of its own. */
export function agentPrompt(url: string, client: PromptClient = 'claude-code'): string {
  const [where, code, signIn] = promptParts(url, client)
  return [
    `Add the SecFlash MCP server for me. It is a remote HTTP (streamable) MCP server named "${MCP_SERVER_NAME}" at ${url}.`,
    where,
    ...(code ? [code] : []),
    'Do not add a token or an Authorization header: SecFlash uses an OAuth sign-in.',
    `${signIn} ${SIGNS_IN}`,
  ].join('\n\n')
}
