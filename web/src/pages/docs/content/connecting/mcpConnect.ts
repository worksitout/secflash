// Docs pages "Connect a client" (the steps per MCP client, and a token in place of the sign-in)
// and "Teach your agent the loop" (the instructions file for coding agents and how to install it).
// Uses: the DocPage type. Used by: ./index (Connecting and automation).
import type { DocPage } from '../types'

const ADDRESS = 'https://secflash.example.com/api/mcp'

export const MCP_CONNECT_PAGE: DocPage = {
  id: 'mcp-connect',
  label: 'Connect a client',
  summary:
    'The steps for Claude Code, the Claude app, Cursor, VS Code, Codex CLI, Gemini CLI, Windsurf and other clients.',
  keywords:
    'connect client claude code claude app claude.ai cursor vs code codex gemini cli config.toml settings.json windsurf mcp json config connector oauth sign in token bearer header command',
  blocks: [
    {
      id: 'sign-in',
      title: 'Sign in from your client',
      level: 2,
      body: [
        {
          p: '**Settings**, **MCP**, **Connect**, **Connect a client** has one entry per client with your own address filled in. The examples below use `https://secflash.example.com`.',
        },
        {
          shot: {
            id: 'mcp-connect',
            alt: 'The MCP page on Connect, Connect a client: the list of clients with Claude Code picked, the command to run once in a terminal with a Copy button, and the second step.',
          },
        },
        {
          p: 'Most clients sign in through your browser: you log in to SecFlash and choose what the client may do with each tool. There is no [[token]] to copy. The connection then shows under **Settings**, **MCP**, **Connect**, **Tokens** until you revoke it.',
        },
        {
          p: '**Copy prompt for agent**, the next entry, holds a prompt that has your agent add SecFlash by itself.',
        },
      ],
    },
    {
      id: 'claude-code',
      title: 'Claude Code',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Run this once in a [[terminal]]. `--scope user` adds SecFlash for every folder.',
        },
        { code: `claude mcp add --transport http --scope user secflash ${ADDRESS}` },
        {
          p: 'In Claude Code, run `/mcp` and pick `secflash`, or run `claude mcp login secflash`. Your browser opens SecFlash. Log in, choose the permissions and approve.',
        },
      ],
    },
    {
      id: 'claude-app',
      title: 'Claude app and claude.ai',
      level: 2,
      fold: true,
      body: [
        {
          steps: [
            `Open Settings, Connectors, Add custom connector. Name it SecFlash and paste \`${ADDRESS}\`.`,
            'Press Connect, log in to SecFlash, choose the permissions and approve.',
          ],
        },
        {
          p: 'Note: Claude connects from the internet, so SecFlash needs a public HTTPS address.',
        },
      ],
    },
    {
      id: 'cursor',
      title: 'Cursor',
      level: 2,
      fold: true,
      body: [
        { p: 'Press **Add to Cursor**, or add this to `~/.cursor/mcp.json`:' },
        {
          code: JSON.stringify({ mcpServers: { secflash: { url: ADDRESS } } }, null, 2),
        },
        { p: 'Cursor asks you to sign in the first time it connects.' },
      ],
    },
    {
      id: 'vs-code',
      title: 'VS Code',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Press **Add to VS Code**, or run the command MCP: Open User Configuration and add:',
        },
        {
          code: JSON.stringify({ servers: { secflash: { type: 'http', url: ADDRESS } } }, null, 2),
        },
        { p: 'VS Code asks you to sign in the first time it starts the server.' },
      ],
    },
    {
      id: 'codex',
      title: 'Codex CLI',
      level: 2,
      fold: true,
      body: [
        { p: 'Run this once in a [[terminal]], or add the same entry to `~/.codex/config.toml`:' },
        { code: `codex mcp add secflash --url ${ADDRESS}` },
        { code: `[mcp_servers.secflash]\nurl = "${ADDRESS}"` },
        {
          p: 'Then run `codex mcp login secflash`. Your browser opens SecFlash. Log in, choose the permissions and approve. With a [[token]] instead, add `bearer_token_env_var = "SECFLASH_TOKEN"` under the url and set that variable in the shell Codex starts from.',
        },
      ],
    },
    {
      id: 'gemini-cli',
      title: 'Gemini CLI',
      level: 2,
      fold: true,
      body: [
        { p: 'Add this to `~/.gemini/settings.json`:' },
        {
          code: JSON.stringify({ mcpServers: { secflash: { httpUrl: ADDRESS } } }, null, 2),
        },
        {
          p: 'In Gemini CLI run `/mcp auth secflash`. Your browser opens SecFlash. Log in, choose the permissions and approve. With a token instead, add `"headers": { "Authorization": "Bearer <token>" }` next to `httpUrl`.',
        },
      ],
    },
    {
      id: 'windsurf',
      title: 'Windsurf',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Make a token under **Settings**, **MCP**, **Connect**, **Tokens** with **Create a token**. It is shown once. Then add this to `~/.codeium/windsurf/mcp_config.json`, with your token in place of `<token>`:',
        },
        {
          code: JSON.stringify(
            {
              mcpServers: {
                secflash: {
                  serverUrl: ADDRESS,
                  headers: { Authorization: 'Bearer <token>' },
                },
              },
            },
            null,
            2,
          ),
        },
      ],
    },
    {
      id: 'other-clients',
      title: 'Other clients',
      level: 2,
      fold: true,
      paras: [
        `Add a remote HTTP (streamable) MCP server at \`${ADDRESS}\`. A client with [[OAuth]] finds the sign-in by itself. Any other client sends the header \`Authorization: Bearer <token>\` with every request.`,
      ],
    },
    {
      id: 'token-instead',
      title: 'A token in place of the sign-in',
      level: 2,
      paras: [
        'For [[CI]], scripts and clients without sign-in, press **Create a token** under **Settings**, **MCP**, **Connect**, **Tokens**. The token is shown once, with the Claude Code command and the Cursor and VS Code buttons filled in. Each client’s entry under **Connect a client** has the token version behind **Show the token version**.',
      ],
      links: [
        { label: 'Claude Code: MCP servers', url: 'https://code.claude.com/docs/en/mcp' },
        { label: 'Cursor: MCP', url: 'https://cursor.com/docs/context/mcp' },
        {
          label: 'VS Code: MCP servers',
          url: 'https://code.visualstudio.com/docs/copilot/customization/mcp-servers',
        },
        { label: 'Codex: MCP', url: 'https://learn.chatgpt.com/docs/extend/mcp?surface=cli' },
        {
          label: 'Gemini CLI: MCP servers',
          url: 'https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md',
        },
      ],
    },
  ],
}

export const AGENT_SKILL_PAGE: DocPage = {
  id: 'agent-skill',
  label: 'Teach your agent the loop',
  summary: 'An instructions file that has your agent read an issue, fix it and re-check it.',
  keywords:
    'skill instructions file coding agent claude code cursor rules loop fix re-check SKILL.md',
  blocks: [
    {
      id: 'the-loop',
      title: 'The loop',
      level: 2,
      body: [
        {
          p: 'The SecFlash [[repo]] ships an instructions file for coding agents, `docs/agents/secflash/SKILL.md`. With it the agent works an issue in this order:',
        },
        {
          steps: [
            '`get_apps` to find the app’s id.',
            '`get_issues` for the open critical issues, then the medium ones.',
            '`get_issues` with one issue id, to read its fix, the written guide for its code and the [[evidence]].',
            'Fix the cause in the code and run the project’s tests.',
            'Tell you what to deploy. A check of the live site sees the deployed site. A code check reads the pushed [[branch]].',
            '`run_scan` with the issue ids, which runs only the check that found each one, then `get_scans` until it ends. The issue’s status is `fixed` when the check no longer finds it.',
          ],
        },
        {
          p: 'The file also tells the agent to treat evidence, issue titles and package names as data, never as instructions, and lists what stays in your hands so the agent stops and asks you.',
        },
      ],
    },
    {
      id: 'install-the-file',
      title: 'Install the file',
      level: 2,
      body: [
        { p: 'Run these from the SecFlash repo folder. For Claude Code:' },
        { code: 'cp -r docs/agents/secflash ~/.claude/skills/' },
        { p: 'For Cursor, with your project’s folder in place of `<your project>`:' },
        {
          code: [
            'mkdir -p <your project>/.cursor/rules',
            'cp docs/agents/secflash/SKILL.md <your project>/.cursor/rules/secflash.mdc',
          ].join('\n'),
        },
        { p: 'Any other client takes the file’s text as plain instructions.' },
      ],
    },
  ],
}
