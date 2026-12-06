// Tests for the MCP connect helpers: the Claude Code line signs in at user scope (a token header
// only when given one), the Cursor and VS Code install links carry the right config, and the agent
// prompt asks for user scope and no token, and the CI workflow keeps the token a secret.
// Uses: vitest, lib/mcpConnect. Used by: `pnpm test`.
import {
  agentPrompt,
  ciWorkflow,
  claudeCodeCommand,
  codexAddCommand,
  codexConfig,
  codexTokenExport,
  cursorConfig,
  cursorInstallUrl,
  geminiConfig,
  mcpUrl,
  PROMPT_CLIENTS,
  secflashAddress,
  vscodeConfig,
  vscodeInstallUrl,
} from './mcpConnect'

const ADDR = 'https://secflash.example/api/mcp'

describe('mcpConnect', () => {
  it('uses the server address, else this page', () => {
    expect(mcpUrl(ADDR)).toBe(ADDR)
    expect(mcpUrl(null)).toBe(`${window.location.origin}/api/mcp`)
  })

  it('builds the Claude Code line for every folder, signing in unless given a token', () => {
    expect(claudeCodeCommand(ADDR)).toBe(
      'claude mcp add --transport http --scope user secflash https://secflash.example/api/mcp',
    )
    expect(claudeCodeCommand(ADDR, 'sfm_abc')).toBe(
      'claude mcp add --transport http --scope user secflash https://secflash.example/api/mcp --header "Authorization: Bearer sfm_abc"',
    )
  })

  it('makes install links that sign in, or carry the token when given one', () => {
    const cursor = new URL(cursorInstallUrl(ADDR))
    expect(cursor.protocol).toBe('cursor:')
    expect(cursor.searchParams.get('name')).toBe('secflash')
    expect(JSON.parse(atob(cursor.searchParams.get('config') ?? ''))).toEqual({ url: ADDR })
    const withToken = new URL(cursorInstallUrl(ADDR, 'sfm_x'))
    expect(JSON.parse(atob(withToken.searchParams.get('config') ?? '')).headers).toEqual({
      Authorization: 'Bearer sfm_x',
    })

    const vs = vscodeInstallUrl(ADDR)
    expect(vs.startsWith('vscode:mcp/install?')).toBe(true)
    expect(JSON.parse(decodeURIComponent(vs.split('?')[1]))).toEqual({
      name: 'secflash',
      type: 'http',
      url: ADDR,
    })
    expect(vscodeInstallUrl(ADDR, 'sfm_x')).toContain(encodeURIComponent('Bearer sfm_x'))
  })

  it('writes the global config files without a header unless given a token', () => {
    expect(JSON.parse(cursorConfig(ADDR))).toEqual({ mcpServers: { secflash: { url: ADDR } } })
    expect(JSON.parse(vscodeConfig(ADDR))).toEqual({
      servers: { secflash: { type: 'http', url: ADDR } },
    })
    expect(cursorConfig(ADDR, 'sfm_x')).toContain('Bearer sfm_x')
  })

  it('writes Codex config.toml as valid TOML, the token only as an env var name', () => {
    const toml = (text: string) => {
      // The few TOML forms the snippet uses: one [a.b] table, then key = "string" lines.
      const lines = text.split('\n')
      expect(lines[0]).toMatch(/^\[mcp_servers\.secflash\]$/)
      const out: Record<string, string> = {}
      for (const line of lines.slice(1)) {
        const m = /^([a-z_]+) = ("(?:[^"\\\n]|\\.)*")$/.exec(line)
        expect(m).not.toBeNull()
        out[m![1]] = JSON.parse(m![2]) // a TOML basic string reads as a JSON string here
      }
      return out
    }
    expect(toml(codexConfig(ADDR))).toEqual({ url: ADDR })
    const withToken = codexConfig(ADDR, 'sfm_x')
    expect(toml(withToken)).toEqual({ url: ADDR, bearer_token_env_var: 'SECFLASH_TOKEN' })
    expect(withToken).not.toContain('sfm_x')
    expect(codexAddCommand(ADDR)).toBe(`codex mcp add secflash --url ${ADDR}`)
    expect(codexTokenExport('<token>')).toBe('export SECFLASH_TOKEN="<token>"')
  })

  it('writes Gemini CLI settings.json with httpUrl, headers only with a token', () => {
    expect(JSON.parse(geminiConfig(ADDR))).toEqual({ mcpServers: { secflash: { httpUrl: ADDR } } })
    expect(JSON.parse(geminiConfig(ADDR, '<token>'))).toEqual({
      mcpServers: { secflash: { httpUrl: ADDR, headers: { Authorization: 'Bearer <token>' } } },
    })
  })

  it('writes the CI workflow for this SecFlash, the token only as a secret', () => {
    expect(secflashAddress(`${ADDR}/`)).toBe('https://secflash.example')
    const yaml = ciWorkflow(ADDR, 'https://shop.example')
    expect(yaml).toContain('secflash-url: https://secflash.example\n')
    expect(yaml).toContain('app: https://shop.example')
    expect(yaml).toContain('SECFLASH_TOKEN: ${{ secrets.SECFLASH_TOKEN }}')
    expect(yaml).toContain('fail-on: critical')
  })

  it('gives the agent a prompt for user scope and the sign-in, never a token', () => {
    const prompt = agentPrompt(ADDR)
    expect(prompt).toContain(claudeCodeCommand(ADDR))
    expect(prompt).toContain('user level')
    expect(prompt).toContain('/mcp')
    expect(prompt).not.toContain('Bearer')
    // One paragraph per step, the command on a line of its own.
    expect(prompt.split('\n\n')).toContain(claudeCodeCommand(ADDR))
  })

  it.each([
    ['cursor', cursorConfig(ADDR), '~/.cursor/mcp.json'],
    ['vscode', vscodeConfig(ADDR), 'MCP: Open User Configuration'],
    ['codex', codexAddCommand(ADDR), 'codex mcp login secflash'],
    ['gemini', geminiConfig(ADDR), '/mcp auth secflash'],
  ] as const)('gives %s its own entry and sign-in, never a token', (client, entry, words) => {
    const prompt = agentPrompt(ADDR, client)
    expect(prompt.split('\n\n')).toContain(entry)
    expect(prompt).toContain(words)
    expect(prompt).not.toContain('Bearer')
    expect(prompt).not.toContain('claude mcp add')
  })

  it('tells any other agent what to add, with no command of its own', () => {
    const prompt = agentPrompt(ADDR, 'other')
    expect(prompt).toContain(ADDR)
    expect(prompt).toContain('HTTP (streamable)')
    expect(prompt).not.toContain('claude mcp add')
    expect(PROMPT_CLIENTS).toContain('other')
  })
})
