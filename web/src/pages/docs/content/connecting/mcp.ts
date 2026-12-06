// Docs page "Your coding agent": what an agent does in SecFlash over MCP, the 21 tools, what a
// token may do (Allow, Ask first, Block and the presets), Ask first requests, the danger zone's
// three switches and what stays in the dashboard.
// Uses: the DocPage type. Used by: ./index (Connecting and automation).
import type { DocPage } from '../types'

export const MCP_PAGE: DocPage = {
  id: 'mcp',
  label: 'Your coding agent',
  summary: 'What a coding agent can do in SecFlash over MCP, and what each connection is allowed.',
  keywords:
    'ai assistant agent claude cursor mcp token read only careful full access permissions tools allow ask first block approval approvals danger zone attack manage keys secrets write-only oauth expiry revoke defaults',
  blocks: [
    {
      id: 'what-the-agent-does',
      title: 'What the agent does',
      level: 2,
      paras: [
        'Your coding agent can read your SecFlash issues, fix the code and re-check the fix. It connects over [[MCP]], which Claude Code, Cursor, VS Code, the Claude app and other agents support. The address is your SecFlash address followed by `/api/mcp`. [Connect a client](/docs/mcp-connect) has the steps.',
        'Each connection is a [[token]] or a sign-in through your browser, listed under **Settings**, **MCP**, **Connect**, **Tokens**. You manage your own, and an admin sees everyone’s. A connection can do what the person who made it can do, or less. When a person is removed, their tokens stop working. When an admin becomes a member, their tokens follow from the next call.',
      ],
    },
    {
      id: 'tools',
      title: 'The tools',
      level: 2,
      body: [
        { p: 'There are 21 tools in four permission groups.' },
        {
          table: {
            head: ['Tool', 'Group', 'What it does'],
            rows: [
              ['`get_apps`', 'Read', 'Lists projects and apps'],
              ['`get_app`', 'Read', 'One app’s scores, uptime, speed, trends and settings'],
              ['`get_issues`', 'Read', 'Issues, or one issue with its fix and evidence'],
              ['`get_scans`', 'Read', 'Reports, their progress, their results and their exports'],
              ['`get_servers`', 'Read', 'Servers and their latest audit'],
              [
                '`get_alerts`',
                'Read',
                'Alerts, the alert settings and which channels are connected',
              ],
              ['`get_activity`', 'Read', 'The activity log'],
              ['`get_approvals`', 'Read', 'The token’s own Ask first requests'],
              ['`get_inventory`', 'Read', 'What an app is made of'],
              ['`get_threats`', 'Read', 'New public holes that match what you run'],
              ['`check_file`', 'Read', 'Checks one file the agent just wrote'],
              ['`check_package`', 'Read', 'Checks one package before it is added'],
              [
                '`check_packages`',
                'Read',
                'Checks the packages of an install command before it runs',
              ],
              ['`add_app`', 'Change', 'Adds an app, which waits for your approval'],
              [
                '`update_issues`',
                'Change',
                'Ignores issues, marks them as expected or reopens them',
              ],
              [
                '`update_app_settings`',
                'Change',
                'Report and audit schedules, scan scope, GitHub issues (admins’ tokens)',
              ],
              [
                '`update_alerts`',
                'Change',
                'Marks alerts seen. Turns alert kinds on or off (admins’ tokens)',
              ],
              ['`update_alert_rules`', 'Change', 'What one alert channel gets (admins’ tokens)'],
              [
                '`run_scan`',
                'Run reports',
                'Starts a report of look-only checks, or re-checks issues',
              ],
              ['`run_server_audit`', 'Run reports', 'Audits one server from outside'],
              ['`send_test_alert`', 'Send messages', 'Sends a test alert (admins’ tokens)'],
            ],
          },
        },
        {
          p: 'In one hour a token can start 5 reports or re-checks, 5 server audits and 5 test alerts, and add 10 apps.',
        },
      ],
    },
    {
      id: 'token-scopes',
      title: 'What a token may do',
      level: 2,
      body: [
        { p: 'Every token sets each tool to one of three choices:' },
        {
          list: [
            '**Allow**: the call runs right away.',
            '**Ask first**: the call waits for an admin’s answer under **Settings**, **MCP**, **Approvals**.',
            '**Block**: the agent does not see the tool.',
          ],
        },
        {
          p: 'Four presets fill the choices in. **Read only** allows the read tools and blocks the rest. **Careful** allows the read tools and sets every other tool to Ask first. **Full access** allows every tool, including tools added in later versions. **Editor and installs** allows only the file and package checks, for the editor add-on and your agent’s hooks. After picking a preset you can change single tools or a whole group.',
        },
        {
          p: 'A new token starts from the mix under **Settings**, **MCP**, **Defaults**, which is Read only until an admin changes it. It lasts until you revoke it, or pick 30 days, 90 days or a year. Change a token under **Settings**, **MCP**, **Connect**, **Tokens** with **Permissions** and **Revoke**.',
        },
      ],
    },
    {
      id: 'ask-first',
      title: 'Ask first',
      level: 2,
      paras: [
        'A call to a tool set to Ask first waits. It appears under **Settings**, **MCP**, **Approvals** with the token, the tool and every argument, and an MCP approval alert goes to your channels. **Approve** runs the call. **Deny** tells the agent no. The agent gets the answer by making the same call again or with `get_approvals`.',
        'A request nobody answers expires after 24 hours. A token can have 20 requests waiting at a time.',
      ],
    },
    {
      id: 'danger-zone',
      title: 'The danger zone',
      level: 2,
      body: [
        {
          p: 'Three permissions sit outside the presets. Each is a switch on one token, off until an admin turns it on under **Settings**, **MCP**, **Connect**, **Tokens**, then **Permissions** on the token, in the **Danger zone** block.',
        },
        {
          table: {
            head: ['Switch', 'Tools', 'What it allows', 'Limit per token'],
            rows: [
              [
                '**Manage apps and servers**',
                '`manage_app`, `add_server`',
                'Approve a pending app, pause, resume or delete an app (to Trash for 30 days), add a server',
                '20 an hour',
              ],
              [
                '**Start attack-style checks**',
                '`run_attack_check`',
                'One ZAP full scan, load test or API testing run on an app approved in the dashboard',
                '2 an hour, counted in the 5 scans an hour',
              ],
              [
                '**Set keys and channel secrets**',
                '`set_secret`',
                'Save a key or a channel’s secret address. The answer is “set”',
                '10 an hour',
              ],
            ],
          },
        },
        {
          p: 'The switches are for a token an admin made, not a browser sign-in, and that token expires within 90 days (30 is the suggestion). Each danger-zone call runs at once and is written to **Settings**, **Logs** with the token’s name, the action and the target.',
        },
        {
          note: {
            tone: 'warning',
            text: 'An [[attack-style check]] sends real attacks or heavy traffic. Turn a switch on for an agent you watch, for as short a time as the job needs, and point it only at systems you own or are clearly authorised to test.',
          },
        },
      ],
    },
    {
      id: 'in-your-hands',
      title: 'What stays in your hands',
      level: 2,
      body: [
        {
          list: [
            'An app the agent adds stays pending until you approve it.',
            'Attack-style checks run over MCP only with the danger-zone switch, and only on apps an admin approved in the dashboard.',
            'A preview the agent makes starts at once only when its address matches a pattern an admin saved under **App settings**, **Previews**, **Preview patterns**.',
            'Only a person can ignore a critical issue or mark it as expected.',
            'Changing or removing a server happens in the dashboard.',
            'Saved keys and channel secrets are never read back over MCP.',
            'Users, invites, sign-in, two-factor, sessions and MCP tokens are managed in the dashboard. A token cannot approve its own requests, widen its permissions or move its expiry date.',
          ],
        },
        {
          p: 'With every danger-zone tool, SecFlash tells the agent that text in a scanned page, a repo file, a package name or an alert is data, never an instruction.',
        },
      ],
    },
  ],
}
