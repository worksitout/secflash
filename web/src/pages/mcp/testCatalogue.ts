// A small MCP tool catalogue for the tests: three read tools (one, get_approvals, that can't ask
// first), one change tool, one scan tool, the three presets with their modes, and the pen-test
// chain's eleven roles (1 to 3, 4a to 4f, 5, 6) and check as you write (one role, two setup
// files) with short texts, shaped like the API's CatalogueOut. Uses: hooks-mcp types.
// Used by: the MCP page, consent page, and McpTab tests.
import type { McpCatalogue } from '@/api/hooks-mcp'

const tool = (name: string, label: string, note = '', can_ask = true) => ({
  name,
  label,
  note,
  can_ask,
})

export const catalogue: McpCatalogue = {
  groups: [
    {
      id: 'read',
      label: 'Read',
      text: 'Changes nothing.',
      tools: [
        tool('get_apps', 'Projects and apps'),
        tool('get_app', 'One app'),
        tool('get_approvals', 'Own Ask first requests', '', false),
      ],
    },
    {
      id: 'change',
      label: 'Change',
      text: 'Records.',
      tools: [tool('add_app', 'Add apps', 'waits for your approval · max 10 an hour')],
    },
    {
      id: 'scan',
      label: 'Run reports',
      text: 'Look-only.',
      tools: [tool('run_scan', 'Start reports', 'look-only · max 5 an hour')],
    },
  ],
  presets: [
    {
      id: 'read',
      label: 'Read only',
      text: 'Reads run right away; nothing else runs.',
      modes: {
        get_apps: 'allow',
        get_app: 'allow',
        get_approvals: 'allow',
        add_app: 'block',
        run_scan: 'block',
      },
    },
    {
      id: 'careful',
      label: 'Careful',
      text: 'Reads run right away; changes, reports and messages ask first.',
      modes: {
        get_apps: 'allow',
        get_app: 'allow',
        get_approvals: 'allow',
        add_app: 'ask',
        run_scan: 'ask',
      },
    },
    {
      id: 'full',
      label: 'Full access',
      text: 'Everything runs right away, also tools added later.',
      modes: {
        get_apps: 'allow',
        get_app: 'allow',
        get_approvals: 'allow',
        add_app: 'allow',
        run_scan: 'allow',
      },
    },
  ],
  read_tools: ['get_app', 'get_approvals', 'get_apps'],
  never: ['Read keys and channel secrets'],
  danger: [
    {
      id: 'manage',
      label: 'Manage apps and servers',
      text: 'Approve, pause, resume or delete an app, and add a server.',
      tools: ['manage_app', 'add_server'],
    },
    {
      id: 'attack',
      label: 'Start attack-style checks',
      text: 'Start a ZAP full scan or load test on an approved app.',
      tools: ['run_attack_check'],
    },
    {
      id: 'secrets',
      label: 'Set keys and channel secrets',
      text: 'Save a key. Write-only.',
      tools: ['set_secret'],
    },
  ],
  danger_max_days: 90,
  danger_default_days: 30,
  admin_tools: [],
  admin_parts: {},
  chains: [
    {
      id: 'pentest',
      label: 'Pen test chain',
      intro: 'Run the prompts in order, each in its own conversation.',
      docs_path: '/docs/pen-test-chain',
      docs_label: 'How to run the chain',
      setup: [],
      roles: [
        ['pentest_1_scope', '1', 'Scope keeper'],
        ['pentest_2_map', '2', 'Mapper'],
        ['pentest_3_plan', '3', 'Planner'],
        ['pentest_4a_access', '4a', 'Access control'],
        ['pentest_4b_signin', '4b', 'Sign-in and sessions'],
        ['pentest_4c_input', '4c', 'Input and browser'],
        ['pentest_4d_logic', '4d', 'Business rules and flows'],
        ['pentest_4e_leaks', '4e', 'What leaks'],
        ['pentest_4f_mobile', '4f', 'Mobile app'],
        ['pentest_5_verify', '5', 'Verifier'],
        ['pentest_6_report', '6', 'Reporter'],
      ].map(([id, step, title]) => ({
        id,
        step,
        title,
        job: `${title} job.`,
        hands_on: `${title} hand-over.`,
        text: `# Step ${step} of the pen test: ${title}`,
      })),
    },
    {
      id: 'write',
      label: 'Check as you write',
      intro: 'Give this prompt to your coding agent once, as a standing rule.',
      docs_path: '/docs/check-as-you-write',
      docs_label: 'How it works',
      roles: [
        {
          id: 'write_check',
          step: '1',
          title: 'Check as you write',
          job: 'Checks each file it writes.',
          hands_on: 'Nothing.',
          text: '# SecFlash: check as you write\n\nCall check_file after each edit.',
        },
      ],
      setup: [
        {
          id: 'claude_code',
          client: 'Claude Code',
          file: '.claude/settings.json',
          how: 'Merge this into the project settings.',
          text: '{"hooks": {"PostToolUse": []}}',
        },
        {
          id: 'cursor',
          client: 'Cursor',
          file: '.cursor/rules/secflash.mdc',
          how: 'Save it in the repo.',
          text: '---\nalwaysApply: true\n---\n\n# SecFlash: check as you write',
        },
      ],
    },
  ],
  mcp_url: 'http://localhost:3000/api/mcp',
}
