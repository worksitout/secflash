// Docs page for the Connecting group: check code as your agent writes it. The three ways in: the
// secflash command's hooks (`secflash setup <agent>`, which check each file the agent writes and
// hand the findings back), the SecFlash add-on for VS Code, and the "check as you write" prompt
// with the files the MCP page's Set it up offers (Claude Code, Cursor, AGENTS.md, a git pre-commit
// hook); what you see, what is sent and what is kept.
// Uses: the DocPage type. Used by: ./index (Connecting and automation).
import type { DocPage } from '../types'

export const CHECK_AS_YOU_WRITE_PAGE: DocPage = {
  id: 'check-as-you-write',
  label: 'Check code as your agent writes it',
  summary:
    'Each file your coding agent writes goes to SecFlash, and the agent fixes what comes back.',
  keywords:
    'check as you write check_file check_package agent claude code cursor codex gemini copilot devin windsurf cline agents.md hook hooks secflash setup post-edit vs code add-on extension pre-commit rules file write_check',
  blocks: [
    {
      id: 'how-it-works',
      title: 'How it works',
      level: 2,
      paras: [
        'Your coding agent writes a file, and the file goes to your SecFlash server through the check_file tool. SecFlash answers with each problem: the line, what is wrong and how to fix it. The agent fixes the file, and the next save is checked again.',
        'There are three ways in. Hooks are the strongest: the agent runs them on every edit and can’t skip them. The editor add-on underlines problems in any file you save. The prompt asks agents without hooks to call the check themselves.',
      ],
    },
    {
      id: 'what-is-checked',
      title: 'What check_file looks for',
      level: 2,
      paras: [
        'The rules the code scan runs on your [[Repo|repo]], with the same codes and severities: line rules, key patterns, Supabase SQL, browser keys, mobile code and payment webhooks. For JavaScript, TypeScript, Python and the other languages the code scan follows request data in, its Opengrep rules follow a value from the request to a query, a shell command or a fetch. The login check on routes (SF-SEC-725) needs the whole repo, so it comes from the code scan.',
      ],
    },
    {
      id: 'hooks',
      title: 'With your agent’s hooks',
      level: 2,
      body: [
        {
          p: 'A hook is a small program your agent runs by itself after each file it writes. SecFlash’s hook sends the file to check_file and gives the problems back to the agent, which fixes them before it moves on. A clean file stays silent. The same command adds the [safe installs](/docs/safe-installs) check before each install.',
        },
        {
          steps: [
            'Install the secflash command once, with Python 3.12: `pip install secflash-cli`.',
            'Run `secflash login` and give your SecFlash address. Your browser opens SecFlash with a code: check it matches the one in your terminal and click Allow. The command gets a [[Token|token]] that runs only the checks and keeps it in your computer’s password store. Where no browser can reach SecFlash, run `secflash login --token` and paste an MCP token of the Editor and installs type.',
            'In your project folder, run `secflash setup` with your agent’s name, such as `secflash setup claude-code`. Add `--user` for all your projects.',
            'Restart the agent.',
          ],
        },
        {
          table: {
            head: ['Agent', 'Command', 'The findings reach the agent'],
            rows: [
              ['Claude Code', '`secflash setup claude-code`', 'Right after the edit'],
              ['Cursor', '`secflash setup cursor`', 'When it stops, as a follow-up message'],
              [
                'Codex',
                '`secflash setup codex`',
                'Right after the edit; trust the hooks once with /hooks',
              ],
              ['Gemini CLI', '`secflash setup gemini-cli`', 'Right after the edit'],
              [
                'GitHub Copilot',
                '`secflash setup copilot`',
                'Right after the edit, in Copilot CLI',
              ],
              ['Devin Desktop', '`secflash setup devin`', 'Right after the edit'],
              ['Cline, Windsurf', 'The prompt below', 'It calls check_file itself'],
            ],
          },
        },
        {
          p: 'The hooks go beside yours, and nothing else in the file changes. `secflash setup` on its own lists the agents and their files; `--remove` takes SecFlash out again. When your SecFlash server is out of reach, the edit goes ahead with one warning line; set `SECFLASH_STRICT=1` to stop the agent instead.',
        },
      ],
    },
    {
      id: 'editor',
      title: 'In your editor',
      level: 2,
      paras: [
        'The SecFlash add-on for VS Code checks each file you save, whoever wrote it. Problems are underlined like spelling mistakes, and hovering one shows the fix. Fix with my agent sends a problem to your agent as a ready request. Run SecFlash: Sign in once: your browser opens SecFlash, you check the code and click Allow. SecFlash: Set token takes an MCP token of the Editor and installs type instead. Until the add-on is in the store, it installs from a file.',
      ],
    },
    {
      id: 'get-the-prompt',
      title: 'The prompt, for every agent',
      level: 2,
      paras: [
        'Open Agent prompts under Resources, then Check as you write. Your agent needs SecFlash’s [[MCP]] tools for it: see Connect your AI assistant. Set it up, under the prompt, has a ready file for each tool:',
      ],
      list: [
        'Claude Code: the prompt goes in CLAUDE.md. The Claude Code block holds the two hooks `secflash setup claude-code` adds to .claude/settings.json. Without the command, the block for Claude Code without the command makes it call check_file after each edit.',
        'Cursor: save the block as .cursor/rules/secflash.mdc, a rule for every chat in the project.',
        'Codex and other agents: add the block to AGENTS.md at the root of the project. Cline reads rules from .clinerules/ and Windsurf from .windsurf/rules/.',
        'No agent: save the block as .git/hooks/pre-commit and make it executable, with SECFLASH_URL and SECFLASH_TOKEN set in your shell. A commit with a critical, high or medium finding stops; --no-verify skips the check once.',
      ],
    },
    {
      id: 'what-you-see',
      title: 'What you will see in your agent',
      level: 2,
      paras: [
        'When the file is clean, nothing. Otherwise the agent reads the finding and changes the file:',
      ],
      code: [
        'SecFlash checked src/routes/login.ts as it was saved and found 1 problem:',
        '- line 14, SF-SEC-704, medium: SQL text joined with a value, then run',
        '  Fix: Pass values as query parameters instead of pasting them into the SQL text.',
        'Fixed line 14: the query now uses a placeholder.',
      ].join('\n'),
      list: [
        'Each finding has an issue code, listed under Issue codes.',
        'A key found in a file is shown masked: only its first and last four characters.',
        'Packages the agent adds to package.json, requirements.txt or pyproject.toml are checked too.',
      ],
    },
    {
      id: 'what-is-sent',
      title: 'What is sent, and what is kept',
      level: 2,
      list: [
        'check_file sends the file’s name and text to your own SecFlash server, nowhere else. SecFlash reads it in memory and answers. For the Opengrep rules the text waits seconds in the job list until the worker takes it. The text is never kept and never written to a log.',
        'Activity keeps one line per check: the token, the file’s name, language and size, how many findings and how long it took.',
        'check_package sends a package’s name and version to OSV.dev, the public database of package holes SecFlash’s [[Dependency|dependency]] check uses.',
        'A file can be up to 512 KB. Each token can check 30 files and 20 packages a minute.',
      ],
    },
    {
      id: 'scope',
      title: 'An app’s code scope',
      level: 2,
      paras: [
        'Give the agent the app’s id, or set `SECFLASH_APP_ID` for the hooks, and files that app’s code scan leaves out come back as out of scope.',
      ],
    },
  ],
}
