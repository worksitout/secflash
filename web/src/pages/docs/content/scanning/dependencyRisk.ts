// Docs page "Dependency risk": how a package hole is rated, the other package issues (holes in
// use, malicious packages, licences) and the AI agent config files. Facts follow
// worker/jobs/code_deps.py, code_reach.py, security/exploit_data.py and core/codes/repo_*.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const DEPENDENCY_RISK_PAGE: DocPage = {
  id: 'dependency-risk',
  label: 'Dependency risk',
  summary: 'How SecFlash rates the packages your code depends on.',
  keywords:
    'dependency dependencies package packages lockfile known hole cve cvss epss kev cisa known exploited malicious malware licence license gpl agpl copyleft lgpl dev only also on the live site indirect mcp agent config npx uvx',
  blocks: [
    {
      id: 'packages',
      title: 'Packages with a known hole',
      level: 2,
      paras: [
        'The code scan reads your [[lockfile|lockfiles]] and reports each package version with a known hole (SF-SEC-701).',
        'Everything is matched on your server. SecFlash downloads [[known-exploited list|CISA’s list]] hourly and the [[EPSS]] scores daily, and sends nothing about your apps.',
      ],
    },
    {
      id: 'rating',
      title: 'How a package hole is rated',
      level: 2,
      body: [
        {
          table: {
            head: ['What the scan knows', 'Effect'],
            rows: [
              [
                'The [[CVSS]] score of the hole',
                '7.0 or higher is critical, 4.0 or higher is medium, lower is info. No score: medium.',
              ],
              [
                'The package is dev-only',
                'One step lower, unless its EPSS score is 10% or more. The issue says **Dev only**.',
              ],
              [
                'The page visit saw the same version load on the live site',
                'One step higher. The issue says **Also on the live site**.',
              ],
              [
                'Nothing in your code imports the package',
                'Medium at most, unless attackers are known to use the hole.',
              ],
              [
                'The package came in through another package',
                'Critical when the hole is on CISA’s list or its EPSS score is 10% or more. Otherwise medium at most.',
              ],
            ],
          },
        },
        {
          p: 'Each issue also shows its EPSS score: the chance the hole is exploited in the next 30 days. At the same severity, a report lists the likelier one first.',
        },
      ],
    },
    {
      id: 'other-issues',
      title: 'The other package issues',
      level: 2,
      body: [
        {
          table: {
            head: ['Issue', 'Severity', 'What it is'],
            rows: [
              [
                'Hole attackers are using (SF-SEC-712)',
                'Critical',
                'The hole is on CISA’s Known Exploited Vulnerabilities list. The issue shows the date CISA added it and the due date CISA gives US agencies. Outdated JavaScript libraries seen by the page visit get the same treatment (SF-SEC-404).',
              ],
              [
                'Malicious package (SF-SEC-713)',
                'Critical',
                'This exact version is listed as malware. Updating does not help. Remove it, replace every secret the machines that installed it could read, and check the lockfile’s history for when it came in.',
              ],
              [
                'Strong copyleft licence (SF-SEC-714)',
                'Medium',
                'GPL, AGPL, SSPL and similar: licences that can require you to publish your own code. One issue per licence, listing its packages.',
              ],
              ['Weak copyleft licence (SF-SEC-715)', 'Info', 'LGPL, MPL, EPL and similar.'],
              [
                'AI agent config files (SF-SEC-718 to 720)',
                'Medium',
                'See [AI agent config files](/docs/dependency-risk#agent-config).',
              ],
            ],
          },
        },
        {
          p: 'Licences are read from your lockfiles and, for npm and PyPI packages, from the registry. A package with no licence on record shows as **Not known** in the Inventory. Licence issues are medium at most and are not legal advice.',
        },
      ],
    },
    {
      id: 'agent-config',
      title: 'AI agent config files',
      level: 2,
      body: [
        {
          p: 'The scan reads the [[MCP]] server lists that coding agents take from a repo: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.roo/mcp.json`, `.gemini/settings.json`, `.codex/config.toml`, `mcp_config.json`, `claude_desktop_config.json` and `cline_mcp_settings.json`. It reports three things, one issue per kind per file:',
        },
        {
          list: [
            'A key or token written in the file where a `${NAME}` reference belongs. SecFlash stores where the key sits, never its value.',
            'A server started with `npx`, `uvx` or a similar runner and no exact version.',
            'A server reached over plain `http` on a host that is not local.',
          ],
        },
        { p: 'The files are only read. No server in them is started or contacted.' },
        {
          p: 'Note: if CISA’s list or the EPSS scores are over a week old, scans still run and the evidence says so.',
        },
      ],
    },
  ],
}
