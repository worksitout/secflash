// Docs page for the Connecting group: safe installs. What SecFlash checks before a package is
// installed (check_packages), the secflash command in the terminal (`secflash safe`, `secflash
// setup shell`), the before-command hooks `secflash setup <agent>` adds, the commands it reads,
// what happens when SecFlash can't be reached, and what is sent and kept.
// Uses: the DocPage type. Used by: ./index (Connecting and automation), checkAsYouWrite (links).
import type { DocPage } from '../types'

export const SAFE_INSTALLS_PAGE: DocPage = {
  id: 'safe-installs',
  label: 'Safe installs',
  summary:
    'SecFlash checks each package before you or your agent install it, and stops the bad ones.',
  keywords:
    'safe installs install npm pnpm yarn bun npx pip uv poetry pipx package typosquat look-alike made up hallucinated malware check_packages secflash safe secflash setup shell hook before install',
  blocks: [
    {
      id: 'why',
      title: 'Why check a package first',
      level: 2,
      paras: [
        'Coding agents install packages on their own, and now and then they make up a name or get one slightly wrong. Attackers register exactly those names. A [[Malicious package|malicious package]] can run its own code the moment it is installed, so the check has to come before the install, not after.',
      ],
    },
    {
      id: 'what-is-checked',
      title: 'What SecFlash checks',
      level: 2,
      table: {
        head: ['What it finds', 'What happens'],
        rows: [
          ['A known malicious package', 'Stopped'],
          ['A name the registry doesn’t know, which looks made up', 'Stopped'],
          ['A name that looks like a popular one and is new or barely used', 'Stopped'],
          ['A name that looks like a popular one', 'You are asked'],
          ['A package first published days ago, or barely used', 'You are asked'],
          ['A version only days old', 'You are asked'],
          ['Known security holes, with the version that fixes them', 'You are asked'],
        ],
      },
      paras: [
        'It reads packages from npm and PyPI. A popular package used by many projects is never taken for a look-alike.',
      ],
    },
    {
      id: 'set-up',
      title: 'Set it up',
      level: 2,
      steps: [
        'Install the secflash command once, with Python 3.12: `pip install secflash-cli`.',
        'Run `secflash login` and give your SecFlash address. Your browser opens SecFlash with a code: check it matches the one in your terminal and click Allow. The command gets a [[Token|token]] that runs only the checks and keeps it in your computer’s own password store.',
        'Where no browser can reach SecFlash, such as in CI, run `secflash login --token` and paste an MCP token of the Editor and installs type, or pipe it in.',
      ],
    },
    {
      id: 'terminal',
      title: 'In your terminal',
      level: 2,
      paras: [
        'Put `secflash safe` in front of an install: `secflash safe npm install left-pad`. SecFlash checks the package and runs the install only when nothing is wrong. When you are asked, you answer yes or no.',
        'To check every install without typing that, run `secflash setup shell --write` once and open a new [[Terminal|terminal]]. A plain `npm install x` or `pip install x` then goes through the check. It adds one marked block to your shell’s start file; `secflash setup shell --remove` takes it out.',
        'It is your computer: to install a stopped package anyway, add `--i-know`, as in `secflash safe --i-know npm install x`.',
      ],
    },
    {
      id: 'agents',
      title: 'With your agent',
      level: 2,
      paras: [
        'Run `secflash setup` with your agent’s name in the project folder, for example `secflash setup claude-code`, and restart the agent. Before each command the agent runs, SecFlash looks for installs in it and checks their packages. A stopped install never runs, and the agent is told why so it can find the real package. When you are asked, you get the agent’s normal question with SecFlash’s reason. Codex, Gemini CLI and Devin can’t ask from a hook, so there the install waits and the agent asks you.',
        '`secflash setup` on its own lists the agents. The same command adds the [check after each edit](/docs/check-as-you-write#hooks), which also catches a package the agent adds by editing package.json, requirements.txt or pyproject.toml.',
      ],
    },
    {
      id: 'commands',
      title: 'The commands it reads',
      level: 2,
      list: [
        '`npm`, `pnpm`, `yarn`, `bun` and `npx`, also `npm exec`, `pnpm dlx`, `yarn dlx` and `bun x`.',
        '`pip`, `pip3` and `python -m pip`, with the files named after `-r`; `uv add`, `uv pip install`, `uv tool` and `uvx`; `poetry add`; `pipx`.',
        'A plain `npm install` with no package name compares package.json with your last commit and checks what is new or changed.',
        'A package from a folder, a web address or a git address is named as not checked.',
        'Commands joined with `&&`, `;` or `|`, and commands after `cd` or `sudo`, are read too.',
      ],
    },
    {
      id: 'unreachable',
      title: 'When your SecFlash server is out of reach',
      level: 2,
      paras: [
        'The install goes ahead and you see one warning line, so your work never stops because a server is down. To stop the install instead, set `SECFLASH_STRICT=1`.',
      ],
    },
    {
      id: 'what-is-sent',
      title: 'What is sent, and what is kept',
      level: 2,
      list: [
        'The names and versions of the packages go to your own SecFlash server. SecFlash asks npm or PyPI and OSV.dev about them, by name only.',
        'Answers are kept for a day in SecFlash’s memory, so a repeat is quick.',
        'Activity keeps one line per check: which token asked, each package with its answer, and how long it took.',
        'Each token can check 20 install commands a minute.',
      ],
    },
  ],
}
